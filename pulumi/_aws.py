"""
DWE OPA Infrastructure — AWS Pulumi IaC
Provisions: S3 bundle store + IAM + Security Group + Launch Template + ASG + NLB

OPA runs via Docker Compose on each VM (consistent with local dev).
Bundles are pulled from S3 every 30–60 s; /var/opa persistence means OPA survives
a temporary S3 outage on restart.

Run with: pulumi stack select prod && pulumi up --yes
"""

import base64
import json
import textwrap
from pathlib import Path

import boto3
import pulumi
import pulumi_aws as aws
import yaml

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
instance_type        = config.get("instance_type") or "t3.small"
instance_count       = int(config.get("instance_count") or "2")
aws_region           = config.get("aws_region") or "us-east-1"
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
# Secrets from AWS Secrets Manager
# ─────────────────────────────────────────────────────────────────────────────
def get_secret(sid: str) -> dict:
    client = boto3.client("secretsmanager", region_name=aws_region)
    resp = client.get_secret_value(SecretId=sid)
    return json.loads(resp["SecretString"])

secrets = get_secret(secret_id)

vpc_id               = secrets["VPC_ID"]
subnet_ids           = json.loads(secrets["SUBNET_IDS"])
client_source_cidrs  = secrets.get("CLIENT_SOURCE_CIDRS", "10.0.0.0/8").split(",")
monitoring_cidrs     = secrets.get("MONITORING_SOURCE_CIDRS", "10.0.0.0/8").split(",")
signing_public_key   = secrets["OPA_SIGNING_PUBLIC_KEY"]
opa_client_tokens    = secrets.get("OPA_CLIENT_TOKENS", "")
key_name             = secrets.get("KEY_NAME", "")

# ─────────────────────────────────────────────────────────────────────────────
# CloudWatch log group
# ─────────────────────────────────────────────────────────────────────────────
log_group = aws.cloudwatch.LogGroup(
    f"{project_name}-logs{suffix}",
    name=f"/dwe/opa/{project_name}{suffix}",
    retention_in_days=log_retention_days,
    tags=tags,
)

# ─────────────────────────────────────────────────────────────────────────────
# S3 bucket — policy + data bundles (versioning on, public access blocked)
# ─────────────────────────────────────────────────────────────────────────────
bucket = aws.s3.BucketV2(
    f"{project_name}-bundles{suffix}",
    bucket=f"{project_name}-opa-bundles{suffix}",
    tags={**tags, "Name": f"{project_name}-opa-bundles{suffix}"},
)

aws.s3.BucketVersioningV2(
    f"{project_name}-bucket-versioning{suffix}",
    bucket=bucket.id,
    versioning_configuration=aws.s3.BucketVersioningV2VersioningConfigurationArgs(
        status="Enabled",
    ),
)

aws.s3.BucketPublicAccessBlock(
    f"{project_name}-bucket-public-access{suffix}",
    bucket=bucket.id,
    block_public_acls=True,
    block_public_policy=True,
    ignore_public_acls=True,
    restrict_public_buckets=True,
)

aws.s3.BucketServerSideEncryptionConfigurationV2(
    f"{project_name}-bucket-sse{suffix}",
    bucket=bucket.id,
    rules=[aws.s3.BucketServerSideEncryptionConfigurationV2RuleArgs(
        apply_server_side_encryption_by_default=aws.s3.BucketServerSideEncryptionConfigurationV2RuleApplyServerSideEncryptionByDefaultArgs(
            sse_algorithm="AES256",
        ),
    )],
)

# ─────────────────────────────────────────────────────────────────────────────
# IAM — VM role: read-only on opa/* in the bundle bucket
# ─────────────────────────────────────────────────────────────────────────────
instance_role = aws.iam.Role(
    f"{project_name}-role{suffix}",
    name=f"{project_name}-opa-role{suffix}",
    assume_role_policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }),
    tags=tags,
)

aws.iam.RolePolicy(
    f"{project_name}-bundle-read{suffix}",
    role=instance_role.name,
    policy=bucket.arn.apply(lambda arn: json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": f"{arn}/opa/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket"],
                "Resource": arn,
                "Condition": {"StringLike": {"s3:prefix": "opa/*"}},
            },
        ],
    })),
)

aws.iam.RolePolicyAttachment(
    f"{project_name}-ssm{suffix}",
    role=instance_role.name,
    policy_arn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
)

aws.iam.RolePolicyAttachment(
    f"{project_name}-sm-read{suffix}",
    role=instance_role.name,
    policy_arn="arn:aws:iam::aws:policy/SecretsManagerReadWrite",
)

aws.iam.RolePolicyAttachment(
    f"{project_name}-cw{suffix}",
    role=instance_role.name,
    policy_arn="arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy",
)

instance_profile = aws.iam.InstanceProfile(
    f"{project_name}-profile{suffix}",
    name=f"{project_name}-opa-profile{suffix}",
    role=instance_role.name,
    tags=tags,
)

# ─────────────────────────────────────────────────────────────────────────────
# Security Group
# ─────────────────────────────────────────────────────────────────────────────
sg = aws.ec2.SecurityGroup(
    f"{project_name}-sg{suffix}",
    name=f"{project_name}-opa-sg{suffix}",
    description="OPA authz service",
    vpc_id=vpc_id,
    tags={**tags, "Name": f"{project_name}-opa-sg{suffix}"},
)

aws.ec2.SecurityGroupRule(
    f"{project_name}-opa-ingress{suffix}",
    type="ingress", security_group_id=sg.id,
    protocol="tcp", from_port=8181, to_port=8181,
    cidr_blocks=[c.strip() for c in client_source_cidrs],
    description="OPA authz API from allowed clients",
)

aws.ec2.SecurityGroupRule(
    f"{project_name}-diag-ingress{suffix}",
    type="ingress", security_group_id=sg.id,
    protocol="tcp", from_port=8282, to_port=8282,
    cidr_blocks=[c.strip() for c in monitoring_cidrs],
    description="OPA diagnostics from monitoring sources",
)

aws.ec2.SecurityGroupRule(
    f"{project_name}-egress{suffix}",
    type="egress", security_group_id=sg.id,
    protocol="-1", from_port=0, to_port=0,
    cidr_blocks=["0.0.0.0/0"],
)

# ─────────────────────────────────────────────────────────────────────────────
# AMI — Ubuntu 22.04 LTS
# ─────────────────────────────────────────────────────────────────────────────
ubuntu_ami = aws.ec2.get_ami(
    most_recent=True,
    filters=[
        aws.ec2.GetAmiFilterArgs(name="name",               values=["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]),
        aws.ec2.GetAmiFilterArgs(name="virtualization-type", values=["hvm"]),
    ],
    owners=["099720109477"],
)

# ─────────────────────────────────────────────────────────────────────────────
# OPA config — rendered with systems list and signing key
# ─────────────────────────────────────────────────────────────────────────────
def _build_systems_bundle_entries(slist: list[str], indent: int = 2) -> str:
    pad = " " * indent
    lines = []
    for s in slist:
        lines += [
            f"{pad}system-{s}:",
            f"{pad}  service: store",
            f"{pad}  resource: opa/data/systems/{s}/bundle.tar.gz",
            f"{pad}  persist: true",
            f"{pad}  polling: {{min_delay_seconds: 30, max_delay_seconds: 60}}",
            f"{pad}  signing: {{keyid: opa-bundle}}",
        ]
    return "\n".join(lines)

def _build_opa_config(bkt_name: str) -> str:
    systems_entries = _build_systems_bundle_entries(systems_list)
    key_indented = textwrap.indent(signing_public_key.strip(), "      ")
    return f"""services:
  store:
    url: https://{bkt_name}.s3.{aws_region}.amazonaws.com
    credentials:
      s3_signing:
        metadata_credentials:
          aws_region: {aws_region}
          aws_service: s3

bundles:
  policy:
    service: store
    resource: opa/policy/bundle.tar.gz
    persist: true
    polling: {{min_delay_seconds: 30, max_delay_seconds: 60}}
    signing: {{keyid: opa-bundle}}
  shared:
    service: store
    resource: opa/data/shared/bundle.tar.gz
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
# Static files embedded in user-data
# ─────────────────────────────────────────────────────────────────────────────
_api_authz_path = Path(__file__).parent.parent / "opa" / "server" / "api_authz.rego"
_api_authz_content = _api_authz_path.read_text() if _api_authz_path.exists() else ""

# No fallback: deploying without the mask would log emails.
_log_mask_content = (Path(__file__).parent.parent / "opa" / "server" / "log_mask.rego").read_text()

_dc_prod_path = Path(__file__).parent / "bootstrap" / "docker-compose.prod.yml"
_dc_prod_content = _dc_prod_path.read_text() if _dc_prod_path.exists() else ""

# ─────────────────────────────────────────────────────────────────────────────
# User-data startup script
# ─────────────────────────────────────────────────────────────────────────────
def _build_user_data(bkt_name: str) -> str:
    opa_cfg = _build_opa_config(bkt_name)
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

# Client tokens — written from Secrets Manager
aws secretsmanager get-secret-value \\
  --secret-id "{secret_id}" \\
  --region "{aws_region}" \\
  --query SecretString \\
  --output text | jq -r '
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

# CloudWatch agent
curl -fsSL "https://s3.amazonaws.com/amazoncloudwatch-agent/ubuntu/amd64/latest/amazon-cloudwatch-agent.deb" \\
  -o /tmp/cwagent.deb
dpkg -i /tmp/cwagent.deb || true
cat > /opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json << 'CWCFG'
{{
  "logs": {{
    "logs_collected": {{
      "files": {{
        "collect_list": [{{
          "file_path": "/var/log/opa-init.log",
          "log_group_name": "/dwe/opa/{project_name}{suffix}",
          "log_stream_name": "{{instance_id}}",
          "timezone": "UTC"
        }}]
      }}
    }}
  }}
}}
CWCFG
/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl \\
  -a fetch-config -m ec2 \\
  -c file:/opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json -s || true

systemctl daemon-reload
systemctl enable opa
systemctl start opa
"""

# ─────────────────────────────────────────────────────────────────────────────
# NLB Target Group
# ─────────────────────────────────────────────────────────────────────────────
tg = aws.lb.TargetGroup(
    f"{project_name}-tg{suffix}",
    name=f"{project_name}-opa-tg{suffix}",
    port=8181,
    protocol="TCP",
    vpc_id=vpc_id,
    deregistration_delay=30,
    health_check=aws.lb.TargetGroupHealthCheckArgs(
        enabled=True,
        protocol="HTTP",
        port="8181",
        path="/health",
        healthy_threshold=2,
        interval=30,
        timeout=10,
        unhealthy_threshold=3,
    ),
    tags={**tags, "Name": f"{project_name}-opa-tg{suffix}"},
)

# ─────────────────────────────────────────────────────────────────────────────
# NLB — internal, TCP 8181
# ─────────────────────────────────────────────────────────────────────────────
nlb = aws.lb.LoadBalancer(
    f"{project_name}-nlb{suffix}",
    name=f"{project_name}-opa-nlb{suffix}",
    internal=True,
    load_balancer_type="network",
    subnets=subnet_ids,
    enable_cross_zone_load_balancing=True,
    tags={**tags, "Name": f"{project_name}-opa-nlb{suffix}"},
)

aws.lb.Listener(
    f"{project_name}-nlb-listener{suffix}",
    load_balancer_arn=nlb.arn,
    port=8181,
    protocol="TCP",
    default_actions=[aws.lb.ListenerDefaultActionArgs(type="forward", target_group_arn=tg.arn)],
)

# ─────────────────────────────────────────────────────────────────────────────
# Launch Template + Auto Scaling Group
# ─────────────────────────────────────────────────────────────────────────────
user_data_output = bucket.bucket.apply(lambda bkt: base64.b64encode(_build_user_data(bkt).encode()).decode())

lt = aws.ec2.LaunchTemplate(
    f"{project_name}-lt{suffix}",
    name_prefix=f"{project_name}-opa{suffix}-",
    image_id=ubuntu_ami.id,
    instance_type=instance_type,
    key_name=key_name or None,
    vpc_security_group_ids=[sg.id],
    iam_instance_profile=aws.ec2.LaunchTemplateIamInstanceProfileArgs(name=instance_profile.name),
    metadata_options=aws.ec2.LaunchTemplateMetadataOptionsArgs(
        http_endpoint="enabled",
        http_tokens="required",  # IMDSv2
        http_put_response_hop_limit=1,
    ),
    block_device_mappings=[aws.ec2.LaunchTemplateBlockDeviceMappingArgs(
        device_name="/dev/sda1",
        ebs=aws.ec2.LaunchTemplateBlockDeviceMappingEbsArgs(
            volume_size=20,
            volume_type="gp3",
            encrypted=True,
            delete_on_termination=True,
        ),
    )],
    user_data=user_data_output,
    tag_specifications=[aws.ec2.LaunchTemplateTagSpecificationArgs(
        resource_type="instance",
        tags={**tags, "Name": f"opa{suffix}"},
    )],
    tags=tags,
)

asg = aws.autoscaling.Group(
    f"{project_name}-asg{suffix}",
    name=f"{project_name}-opa-asg{suffix}",
    min_size=instance_count,
    max_size=instance_count * 2,
    desired_capacity=instance_count,
    vpc_zone_identifiers=subnet_ids,
    target_group_arns=[tg.arn],
    launch_template=aws.autoscaling.GroupLaunchTemplateArgs(id=lt.id, version="$Latest"),
    health_check_type="ELB",
    health_check_grace_period=300,
    instance_refresh=aws.autoscaling.GroupInstanceRefreshArgs(
        strategy="Rolling",
        preferences=aws.autoscaling.GroupInstanceRefreshPreferencesArgs(
            min_healthy_percentage=50,
            instance_warmup=180,
        ),
    ),
    tags=[aws.autoscaling.GroupTagArgs(key=k, value=v, propagate_at_launch=True)
          for k, v in {**tags, "Name": f"opa{suffix}"}.items()],
)

# ─────────────────────────────────────────────────────────────────────────────
# Outputs
# ─────────────────────────────────────────────────────────────────────────────
pulumi.export("opa_endpoint",  nlb.dns_name.apply(lambda d: f"http://{d}:8181"))
pulumi.export("nlb_dns",       nlb.dns_name)
pulumi.export("bucket_name",   bucket.bucket)
pulumi.export("asg_name",      asg.name)
pulumi.export("environment",   env)
pulumi.export("systems",       systems_csv)
