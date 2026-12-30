"""
DWE OPA Infrastructure — Azure Pulumi IaC
Provisions: Storage Account (bundles) + Managed Identity + NSG + Internal LB + VMSS

OPA runs via Docker Compose on each VM (consistent with local dev).
Bundles are pulled from Azure Blob Storage every 30–60 s via managed identity;
/var/opa persistence means OPA survives a temporary storage outage on restart.

Run with: pulumi stack select prod && pulumi up --yes
"""

import base64
import json
import textwrap
from pathlib import Path

import pulumi
import pulumi_azure_native as azure_native
import yaml
from azure.identity import DefaultAzureCredential
from azure.keyvault.secrets import SecretClient

# ─────────────────────────────────────────────────────────────────────────────
# Hydration config
# ─────────────────────────────────────────────────────────────────────────────
_hydration = Path(__file__).parent / "dwe-hydration.yaml"
_dwe         = yaml.safe_load(_hydration.read_text()) if _hydration.exists() else {}
if _dwe:
    project_name    = _dwe["project_name"]
    adapter_version = _dwe["adapter_version"]
else:
    _cfg         = pulumi.Config()
    project_name    = _cfg.get("project_name") or pulumi.get_project()
    adapter_version = _cfg.get("adapter_version") or "v1.0.0"

# ─────────────────────────────────────────────────────────────────────────────
# Stack config
# ─────────────────────────────────────────────────────────────────────────────
config               = pulumi.Config()
env                  = config.require("environment")
secret_id            = config.require("secret_id")
key_vault_name       = config.require("key_vault_name")
resource_group       = config.require("resource_group")
subscription_id      = config.require("subscription_id")
azure_location       = config.get("azure_location") or "eastus"
vm_size              = config.get("instance_type") or "Standard_B2s"
instance_count       = int(config.get("instance_count") or "2")
opa_version          = config.get("opa_version") or "0.68.0"
systems_csv          = config.get("systems") or "example_system"
log_retention_days   = int(config.get("log_retention_days") or "30")
startup_code_version = config.get("startup_code_version") or ""

systems_list = [s.strip() for s in systems_csv.split(",") if s.strip()]

suffix = f"-{env}" if env != "prod" else ""
tags = {
    "Project":     project_name,
    "ManagedBy":   "Pulumi",
    "Environment": env,
    "Adapter":     "dwe_opa",
}

# ─────────────────────────────────────────────────────────────────────────────
# Secrets from Azure Key Vault
# ─────────────────────────────────────────────────────────────────────────────
def get_secret(kv_name: str, sid: str) -> dict:
    credential = DefaultAzureCredential()
    client = SecretClient(vault_url=f"https://{kv_name}.vault.azure.net/", credential=credential)
    secret = client.get_secret(sid)
    return json.loads(secret.value)

secrets = get_secret(key_vault_name, secret_id)

vnet_id              = secrets["VNET_ID"]
vm_subnet_id         = secrets["VM_SUBNET_ID"]
client_source_cidrs  = secrets.get("CLIENT_SOURCE_CIDRS", "10.0.0.0/8").split(",")
monitoring_cidrs     = secrets.get("MONITORING_SOURCE_CIDRS", "10.0.0.0/8").split(",")
signing_public_key   = secrets["OPA_SIGNING_PUBLIC_KEY"]
opa_client_tokens    = secrets.get("OPA_CLIENT_TOKENS", "")
ssh_public_key       = secrets.get("SSH_PUBLIC_KEY", "")

# ─────────────────────────────────────────────────────────────────────────────
# Storage Account — OPA bundles (single container "opa", versioning on)
# ─────────────────────────────────────────────────────────────────────────────
storage_account_name = f"{project_name.replace('-', '')}opa{env[:3]}"[:24]

storage_account = azure_native.storage.StorageAccount(
    f"{project_name}-sa{suffix}",
    resource_group_name=resource_group,
    account_name=storage_account_name,
    location=azure_location,
    kind="StorageV2",
    sku=azure_native.storage.SkuArgs(name="Standard_LRS"),
    allow_blob_public_access=False,
    enable_https_traffic_only=True,
    minimum_tls_version="TLS1_2",
    tags=tags,
)

blob_container = azure_native.storage.BlobContainer(
    f"{project_name}-container{suffix}",
    resource_group_name=resource_group,
    account_name=storage_account.name,
    container_name="opa",
    public_access="None",
)

# Enable versioning on the blob service
azure_native.storage.BlobServiceProperties(
    f"{project_name}-blob-props{suffix}",
    resource_group_name=resource_group,
    account_name=storage_account.name,
    is_versioning_enabled=True,
)

# ─────────────────────────────────────────────────────────────────────────────
# Managed Identity — VMSS reads bundles (Storage Blob Data Reader on container)
# ─────────────────────────────────────────────────────────────────────────────
identity = azure_native.managedidentity.UserAssignedIdentity(
    f"{project_name}-identity{suffix}",
    resource_group_name=resource_group,
    location=azure_location,
    resource_name_=f"{project_name}-opa-identity{suffix}",
    tags=tags,
)

# Storage Blob Data Reader (2a2b9908-6ea1-4ae2-8e65-a410df84e7d1)
blob_reader_role = azure_native.authorization.RoleAssignment(
    f"{project_name}-blob-reader{suffix}",
    scope=pulumi.Output.format(
        "/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Storage/storageAccounts/{2}/blobServices/default/containers/opa",
        subscription_id, resource_group, storage_account.name,
    ),
    role_definition_id=pulumi.Output.format(
        "/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
        subscription_id,
    ),
    principal_id=identity.principal_id,
    principal_type="ServicePrincipal",
)

# Key Vault Secrets User (4633458b-17de-408a-b874-0445c86b69e6) — read tokens at boot
kv_access = azure_native.authorization.RoleAssignment(
    f"{project_name}-kv-role{suffix}",
    scope=pulumi.Output.format(
        "/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.KeyVault/vaults/{2}",
        subscription_id, resource_group, key_vault_name,
    ),
    role_definition_id=pulumi.Output.format(
        "/subscriptions/{0}/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6",
        subscription_id,
    ),
    principal_id=identity.principal_id,
    principal_type="ServicePrincipal",
)

# ─────────────────────────────────────────────────────────────────────────────
# Log Analytics Workspace
# ─────────────────────────────────────────────────────────────────────────────
log_workspace = azure_native.operationalinsights.Workspace(
    f"{project_name}-logs{suffix}",
    resource_group_name=resource_group,
    location=azure_location,
    workspace_name=f"{project_name}-opa-logs{suffix}",
    sku=azure_native.operationalinsights.WorkspaceSkuArgs(name="PerGB2018"),
    retention_in_days=log_retention_days,
    tags=tags,
)

# ─────────────────────────────────────────────────────────────────────────────
# NSG — 8181 from VNet (via LB), 8282 diagnostics from monitoring sources
# ─────────────────────────────────────────────────────────────────────────────
nsg = azure_native.network.NetworkSecurityGroup(
    f"{project_name}-nsg{suffix}",
    resource_group_name=resource_group,
    location=azure_location,
    network_security_group_name=f"{project_name}-opa-nsg{suffix}",
    security_rules=[
        azure_native.network.SecurityRuleArgs(
            name="AllowOPAFromLB",
            priority=100, direction="Inbound", access="Allow", protocol="Tcp",
            source_port_range="*", destination_port_range="8181",
            source_address_prefix="AzureLoadBalancer", destination_address_prefix="*",
        ),
        azure_native.network.SecurityRuleArgs(
            name="AllowOPAFromVNet",
            priority=110, direction="Inbound", access="Allow", protocol="Tcp",
            source_port_range="*", destination_port_range="8181",
            source_address_prefix="VirtualNetwork", destination_address_prefix="*",
        ),
        azure_native.network.SecurityRuleArgs(
            name="AllowDiagnostics",
            priority=120, direction="Inbound", access="Allow", protocol="Tcp",
            source_port_range="*", destination_port_range="8282",
            source_address_prefixes=[c.strip() for c in monitoring_cidrs],
            destination_address_prefix="*",
        ),
        azure_native.network.SecurityRuleArgs(
            name="DenyAllInbound",
            priority=4096, direction="Inbound", access="Deny", protocol="*",
            source_port_range="*", destination_port_range="*",
            source_address_prefix="*", destination_address_prefix="*",
        ),
    ],
    tags=tags,
)

# ─────────────────────────────────────────────────────────────────────────────
# Internal Standard Load Balancer — TCP 8181
# ─────────────────────────────────────────────────────────────────────────────
lb_name = f"{project_name}-opa-lb{suffix}"
lb_prefix = (
    f"/subscriptions/{subscription_id}/resourceGroups/{resource_group}"
    f"/providers/Microsoft.Network/loadBalancers/{lb_name}"
)

lb = azure_native.network.LoadBalancer(
    f"{project_name}-lb{suffix}",
    resource_group_name=resource_group,
    location=azure_location,
    load_balancer_name=lb_name,
    sku=azure_native.network.LoadBalancerSkuArgs(name="Standard"),
    frontend_ip_configurations=[azure_native.network.FrontendIPConfigurationArgs(
        name="frontend",
        subnet=azure_native.network.SubResourceArgs(id=vm_subnet_id),
        private_ip_allocation_method="Dynamic",
    )],
    backend_address_pools=[azure_native.network.BackendAddressPoolArgs(name="opa-pool")],
    probes=[azure_native.network.ProbeArgs(
        name="opa-health",
        protocol="Http",
        port=8181,
        request_path="/health",
        interval_in_seconds=30,
        number_of_probes=2,
    )],
    load_balancing_rules=[azure_native.network.LoadBalancingRuleArgs(
        name="opa-rule",
        protocol="Tcp",
        frontend_port=8181,
        backend_port=8181,
        frontend_ip_configuration=azure_native.network.SubResourceArgs(id=f"{lb_prefix}/frontendIPConfigurations/frontend"),
        backend_address_pool=azure_native.network.SubResourceArgs(id=f"{lb_prefix}/backendAddressPools/opa-pool"),
        probe=azure_native.network.SubResourceArgs(id=f"{lb_prefix}/probes/opa-health"),
        idle_timeout_in_minutes=4,
        enable_tcp_reset=True,
    )],
    tags=tags,
)

# ─────────────────────────────────────────────────────────────────────────────
# OPA config helpers
# ─────────────────────────────────────────────────────────────────────────────
def _build_systems_bundle_entries(slist: list[str], indent: int = 2) -> str:
    pad = " " * indent
    lines = []
    for s in slist:
        lines += [
            f"{pad}system-{s}:",
            f"{pad}  service: store",
            f"{pad}  resource: data/systems/{s}/bundle.tar.gz",
            f"{pad}  persist: true",
            f"{pad}  polling: {{min_delay_seconds: 30, max_delay_seconds: 60}}",
            f"{pad}  signing: {{keyid: opa-bundle}}",
        ]
    return "\n".join(lines)

def _build_opa_config(sa_name: str) -> str:
    systems_entries = _build_systems_bundle_entries(systems_list)
    key_indented = textwrap.indent(signing_public_key.strip(), "      ")
    return f"""services:
  store:
    url: https://{sa_name}.blob.core.windows.net/opa
    headers:
      x-ms-version: "2020-04-08"
    credentials:
      azure_managed_identity:
        resource: https://storage.azure.com/

bundles:
  policy:
    service: store
    resource: policy/bundle.tar.gz
    persist: true
    polling: {{min_delay_seconds: 30, max_delay_seconds: 60}}
    signing: {{keyid: opa-bundle}}
  shared:
    service: store
    resource: data/shared/bundle.tar.gz
    persist: true
    polling: {{min_delay_seconds: 30, max_delay_seconds: 60}}
    signing: {{keyid: opa-bundle}}
{systems_entries}

keys:
  opa-bundle:
    algorithm: RS256
    key: |
{key_indented}

persistence_directory: /var/opa

decision_logs:
  console: true

status:
  console: true
"""

# ─────────────────────────────────────────────────────────────────────────────
# Static files embedded in startup script
# ─────────────────────────────────────────────────────────────────────────────
_api_authz_path = Path(__file__).parent.parent / "opa" / "server" / "api_authz.rego"
_api_authz_content = _api_authz_path.read_text() if _api_authz_path.exists() else ""

# No fallback: deploying without the mask would log emails.
_log_mask_content = (Path(__file__).parent.parent / "opa" / "server" / "log_mask.rego").read_text()

_dc_prod_path = Path(__file__).parent / "bootstrap" / "docker-compose.prod.yml"
_dc_prod_content = _dc_prod_path.read_text() if _dc_prod_path.exists() else ""

# ─────────────────────────────────────────────────────────────────────────────
# Startup script
# ─────────────────────────────────────────────────────────────────────────────
def _build_startup(sa_name: str) -> str:
    opa_cfg = _build_opa_config(sa_name)
    docker_compose_prod = _dc_prod_content

    return f"""#!/bin/bash
set -euo pipefail
exec > >(tee /var/log/opa-init.log | logger -t opa-init) 2>&1

# startup_code_version={startup_code_version}

apt-get update -y
apt-get install -y curl jq

# Install Docker (includes Compose plugin as `docker compose`)
curl -fsSL https://get.docker.com | sh
systemctl enable docker
systemctl start docker

# Azure CLI (needed to fetch tokens from Key Vault)
curl -sL https://aka.ms/InstallAzureCLIDeb | bash

# OPA config directories
mkdir -p /etc/opa/server /var/opa
chmod 777 /var/opa

# OPA config
cat > /etc/opa/config.yaml << 'OPACFG'
{opa_cfg}
OPACFG

# API authz policy (local file — not in any bundle)
cat > /etc/opa/server/api_authz.rego << 'REGO'
{_api_authz_content}
REGO

# Decision-log masking (local file — not in any bundle)
cat > /etc/opa/server/log_mask.rego << 'REGO'
{_log_mask_content}
REGO

# Client tokens — written from Key Vault via Managed Identity
az login --identity --output none
az keyvault secret show \\
  --vault-name "{key_vault_name}" \\
  --name "{secret_id}" \\
  --query value -o tsv | jq -r '
    .OPA_CLIENT_TOKENS // "" |
    split(",") | map(ltrimstr(" ") | rtrimstr(" ")) |
    {{ "system": {{ "client_tokens": . }} }}
  ' > /etc/opa/server/tokens.json
chmod 600 /etc/opa/server/tokens.json

# Production docker-compose
cat > /etc/opa/docker-compose.yml << 'DCYML'
{docker_compose_prod}
DCYML

# systemd service (manages the docker-compose stack)
cat > /etc/systemd/system/opa.service << 'UNIT'
[Unit]
Description=Open Policy Agent (Docker Compose)
After=docker.service
Requires=docker.service

[Service]
Type=simple
WorkingDirectory=/etc/opa
ExecStart=/usr/bin/docker compose up
ExecStop=/usr/bin/docker compose down
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

# Azure Monitor Agent
wget -q "https://packages.microsoft.com/config/ubuntu/22.04/packages-microsoft-prod.deb" -O /tmp/packages-microsoft-prod.deb
dpkg -i /tmp/packages-microsoft-prod.deb || true
apt-get update -y && apt-get install -y azuremonitoragent || true

systemctl daemon-reload
systemctl enable opa
systemctl start opa
"""

startup_output = storage_account.name.apply(_build_startup)
custom_data = startup_output.apply(lambda s: base64.b64encode(s.encode()).decode())

# ─────────────────────────────────────────────────────────────────────────────
# VMSS
# ─────────────────────────────────────────────────────────────────────────────
vmss = azure_native.compute.VirtualMachineScaleSet(
    f"{project_name}-vmss{suffix}",
    resource_group_name=resource_group,
    vm_scale_set_name=f"{project_name}-opa-vmss{suffix}",
    location=azure_location,
    sku=azure_native.compute.SkuArgs(name=vm_size, capacity=instance_count, tier="Standard"),
    identity=identity.id.apply(lambda iid: azure_native.compute.VirtualMachineScaleSetIdentityArgs(
        type="UserAssigned",
        user_assigned_identities={iid: {}},
    )),
    upgrade_policy=azure_native.compute.UpgradePolicyArgs(mode="Manual"),
    virtual_machine_profile=azure_native.compute.VirtualMachineScaleSetVMProfileArgs(
        os_profile=azure_native.compute.VirtualMachineScaleSetOSProfileArgs(
            computer_name_prefix=f"{(project_name + suffix)[:12]}",
            admin_username="ubuntu",
            linux_configuration=azure_native.compute.LinuxConfigurationArgs(
                disable_password_authentication=True,
                ssh=azure_native.compute.SshConfigurationArgs(
                    public_keys=[azure_native.compute.SshPublicKeyArgs(
                        path="/home/ubuntu/.ssh/authorized_keys",
                        key_data=ssh_public_key,
                    )],
                ) if ssh_public_key else None,
            ),
            custom_data=custom_data,
        ),
        storage_profile=azure_native.compute.VirtualMachineScaleSetStorageProfileArgs(
            image_reference=azure_native.compute.ImageReferenceArgs(
                publisher="Canonical",
                offer="0001-com-ubuntu-server-jammy",
                sku="22_04-lts-gen2",
                version="latest",
            ),
            os_disk=azure_native.compute.VirtualMachineScaleSetOSDiskArgs(
                create_option="FromImage",
                disk_size_gb=30,
                managed_disk=azure_native.compute.VirtualMachineScaleSetManagedDiskParametersArgs(
                    storage_account_type="Premium_LRS",
                ),
            ),
        ),
        network_profile=azure_native.compute.VirtualMachineScaleSetNetworkProfileArgs(
            network_interface_configurations=[
                azure_native.compute.VirtualMachineScaleSetNetworkConfigurationArgs(
                    name=f"{project_name}-nic{suffix}",
                    primary=True,
                    ip_configurations=[
                        azure_native.compute.VirtualMachineScaleSetIPConfigurationArgs(
                            name=f"{project_name}-ipconfig{suffix}",
                            subnet=azure_native.compute.ApiEntityReferenceArgs(id=vm_subnet_id),
                            load_balancer_backend_address_pools=[
                                azure_native.network.SubResourceArgs(
                                    id=lb.id.apply(lambda lid: f"{lid}/backendAddressPools/opa-pool")
                                )
                            ],
                        )
                    ],
                    network_security_group=azure_native.network.SubResourceArgs(id=nsg.id),
                )
            ]
        ),
    ),
    tags=tags,
    opts=pulumi.ResourceOptions(
        depends_on=[blob_reader_role, kv_access, lb],
        replace_on_changes=["virtualMachineProfile"],
        delete_before_replace=True,
    ),
)

# ─────────────────────────────────────────────────────────────────────────────
# Outputs
# ─────────────────────────────────────────────────────────────────────────────
pulumi.export("opa_endpoint",      lb.frontend_ip_configurations.apply(
    lambda configs: f"http://{configs[0].private_ip_address}:8181" if configs else "pending"
))
pulumi.export("storage_account",   storage_account.name)
pulumi.export("vmss_name",         vmss.name)
pulumi.export("environment",       env)
pulumi.export("systems",           systems_csv)
