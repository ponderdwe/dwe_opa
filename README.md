# dwe_opa — OPA Authorization Service

A DWE adapter that runs Open Policy Agent as an internal authorization service. Client applications send one `POST` per request and get `{"result": true}` or `{"result": false}`.

---

## Quick start (local)

`data.json` files are gitignored — populate them before starting (see [Data contracts](#data-contracts) for the format):
```bash
# data/shared/data.json and data/systems/<system>/data.json
# Folder structure is already tracked via .gitkeep files.
```

```bash
docker-compose up
```

```bash
curl -s -X POST http://localhost:8181/v1/data/authz/allow \
  -H "Authorization: Bearer dev-token-change-me" \
  -H "Content-Type: application/json" \
  -d '{
    "input": {
      "user": {
        "email": "alice@example.org",
        "school_role": "Principal",
        "school": "school-a",
        "gradespan": "K-5",
        "region": "west",
        "team": "curriculum"
      },
      "action": "read",
      "resource": {"system": "example_system", "id": "reports"}
    }
  }' | jq .
# → {"result": true}
```

Run the full test suite:
```bash
docker-compose run --rm opa-test
# or locally: cd opa && opa test policies/ server/ tests/ testdata/ -v
```

Change the token: edit `opa/local/tokens.json`.

---

## Concepts

### Identity is external

An identity provider (e.g. OneLogin) supplies five user attributes per request:

| Attribute | Meaning |
|---|---|
| `school_role` | Business role ("Principal", "Teacher") |
| `school` | School identifier |
| `gradespan` | Grade span ("K-5", "9-12") |
| `region` | Geographic region |
| `team` | Functional team |

OPA never stores people. Attributes arrive in `input.user` on every request.

### Two kinds of roles

- **School Role** — a business role from the identity provider.
- **System Role** — a role inside one system (e.g. `editor` in `example_system`).

Each system maps School Roles → System Roles in its `data.json`.

### Shared vs per-system (policy and data)

| | Shared | Per system |
|---|---|---|
| **Policy** | `policies/authz/policy.rego` — the RBAC engine, one endpoint for all clients | `policies/authz/systems/<system>/policy.rego` — optional `allow` or `deny` hooks |
| **Data** | `data/shared/data.json` → `data.shared.*` | `data/systems/<system>/data.json` → `data.systems.<system>.*` |

A change to one system's data never affects another system.

### Default deny

Unknown system, role, resource or action → `false`. A per-system `deny` always wins (including over global admins, by default assumption).

---

## Directory layout

```
dwe_opa/
├── copier.yml
├── docker-compose.yml          ← local testing
├── .env.example
├── opa/
│   ├── data/                   ← data.json files gitignored, folders tracked via .gitkeep
│   │   ├── shared/data.json    ← levels, attributes, global_admins
│   │   └── systems/
│   │       ├── _template/
│   │       └── example_system/data.json
│   ├── testdata/               ← committed sample data for `opa test` (never deployed)
│   ├── policies/authz/
│   │   ├── policy.rego         ← shared RBAC engine (package authz)
│   │   ├── policy_test.rego
│   │   ├── access/             ← authz.access, for apps using dwe-portal-access
│   │   └── systems/
│   │       ├── _template/      ← copy to add a new system
│   │       └── example_system/
│   ├── tests/access/           ← matching cases shared with dwe-portal-access
│   ├── schemas/                ← JSON Schema for data validation
│   ├── server/
│   │   ├── api_authz.rego      ← API lock-down (local file on VM)
│   │   └── log_mask.rego       ← masks emails and person keys in decision logs (local file on VM)
│   ├── local/
│   │   └── tokens.json         ← dev tokens for docker-compose
│   └── scripts/
│       └── new_system.sh       ← scaffold a new system in one command
├── scripts/                    ← CI / pipeline / ops scripts
│   ├── publish_policy.sh       ← CI: test, build, sign, upload
│   ├── publish_data.sh         ← data pipeline: validate, sign, upload
│   └── smoke_test.sh           ← post-deploy allow/deny assertions
├── pulumi/                     ← Pulumi Python IaC (AWS + Azure)
│   └── bootstrap/              ← VM bootstrap: cloud-init, OPA config, prod docker-compose templates
└── ci-templates/               ← GitHub Actions + GitLab CI templates
```

---

## Request contract

```http
POST /v1/data/authz/allow
Authorization: Bearer <client-token>
Content-Type: application/json

{
  "input": {
    "user": {
      "email": "user@example.org",
      "school_role": "Principal",
      "school": "school-a",
      "gradespan": "K-5",
      "region": "west",
      "team": "curriculum"
    },
    "action": "read",
    "resource": {"system": "example_system", "id": "reports"}
  }
}
```

**Client rules:**
- Read `input.user` attributes from the verified identity token server-side — never from browser input.
- Use a 500 ms timeout. On timeout or any error, **deny** (fail closed).
- Cache a decision for at most 30 seconds.
- Treat a missing `result` field as `false`.

---

## Data contracts

### `data/shared/data.json` → `data.shared`

```json
{
  "levels":       {"read": 1, "edit": 2, "admin": 3},
  "attributes":   ["school_role", "school", "gradespan", "region", "team"],
  "global_admins": [],
  "reference":    {"schools": [], "regions": [], "gradespans": [], "teams": []}
}
```

### `data/systems/<system>/data.json` → `data.systems.<system>`

```json
{
  "school_role_to_system": {
    "Principal": ["editor"]
  },
  "resources": {
    "reports": {
      "read":  [{"roles": ["viewer", "editor"]}],
      "edit":  [{"roles": ["editor"]}],
      "admin": [{"roles": ["editor"]}]
    },
    "district-reports": {
      "read": [{"roles": ["editor"], "where": {"region": ["west", "east"]}}]
    }
  }
}
```

**Rule matching:** a rule matches if the user has **one of** its `roles` **and every** `where` key matches. `where` keys must be in `data.shared.attributes`. Level hierarchy: `edit` grants `read`, `admin` grants both.

---

## Storage layout

One bucket (AWS) or storage account (Azure) per deployment, with versioning.

| Path | Contents | Written by |
|---|---|---|
| `opa/policy/bundle.tar.gz` | Shared + per-system Rego | CI only |
| `opa/data/shared/bundle.tar.gz` | Shared `data.json` | Data pipeline only |
| `opa/data/systems/<system>/bundle.tar.gz` | One system's `data.json` | Data pipeline only |

(Azure Blob paths are relative to the `opa` container.)

**Signing:** RS256. Private key in Secrets Manager / Key Vault, readable by CI and pipeline only. Public key in OPA config on VMs.

### Apps using dwe-portal-access (`authz.access`)

The DWE Portal and Track use the `dwe-portal-access` package, which asks `authz.access` (`opa/policies/authz/access/`) at `/v1/data/authz/access/{permissions,allow,hidden,revision}`. Each query carries everything the policy needs (the person's facts, rules, grants, record types and the app's date), so these apps publish no data bundle, hold no signing key, and need only a client token. The policy reads no `data` and holds no people. The input is documented at the top of `policy.rego`.

`opa/tests/access/matching_cases.json` is shared with `dwe-portal-access`, which runs the same cases against its Python matcher and fails if its copy differs from this one. Change both together.

---

## Adding a system

```bash
bash opa/scripts/new_system.sh my_new_system
```

This scaffolds `opa/policies/authz/systems/my_new_system/` from `_template`. Then:

1. **Fill in data** — create `data/systems/my_new_system/data.json` with `school_role_to_system` and `resources`.
   The `data/` directory is mounted as a whole, so OPA picks up the new folder automatically — no docker-compose change needed for data.

2. **Per-system hooks** (optional) — only needed if the shared RBAC engine cannot express the required logic from data alone.
   Uncomment `deny`, `allow`, or `permissions` in `opa/policies/authz/systems/my_new_system/policy.rego`.
   If you add custom rules, also register the policy file in `docker-compose.yml`:
   ```yaml
   - /config/policies/authz/systems/my_new_system/policy.rego
   ```
   If the system only needs data (no custom rules), skip this step entirely.

3. **Test locally**:
   ```bash
   docker-compose run --rm opa-test
   ```

4. **Deploy** — update the Pulumi `systems` config (the scaffold script prints the exact command), then `pulumi up` and `publish_data.sh`.

---

## Publishing data (Airflow DAG stub)

The data pipeline calls `publish_data.sh` from an Airflow BashOperator:

```python
bash_command = """
  PIPELINE_RUN_ID={{ run_id }}
  CLOUD=aws
  AWS_REGION=us-east-1
  S3_BUCKET=my-opa-bundles
  OPA_SIGNING_KEY_ID=opa-signing-key
  bash /path/to/scripts/publish_data.sh system example_system /tmp/example_system.json
"""
```

The task identity needs:
- Write on `s3://bucket/opa/data/*` (AWS) or Blob `opa/data/*` (Azure).
- Read on the OPA signing key secret.

---

## Deploying

### Prerequisites

1. Create the bundle signing keypair and store in Secrets Manager / Key Vault:
   ```bash
   openssl genrsa -out opa-signing-key.pem 2048
   openssl rsa -in opa-signing-key.pem -pubout -out opa-signing-pub.pem
   # Store private key under secret "opa-signing-key", key OPA_SIGNING_PRIVATE_KEY
   # Store public key PEM in the main secret (DWE_DEPLOY_OPA) as OPA_SIGNING_PUBLIC_KEY
   ```

2. Upload the initial data bundles (before `pulumi up` — OPA needs them to pass health checks):
   ```bash
   CI_DEPLOY=true CLOUD=aws GIT_SHA=init bash scripts/publish_policy.sh
   PIPELINE_RUN_ID=init bash scripts/publish_data.sh shared opa/data/shared/data.json
   PIPELINE_RUN_ID=init bash scripts/publish_data.sh system example_system opa/data/systems/example_system/data.json
   ```

### AWS

```bash
cd pulumi
pulumi stack select prod
pulumi config set opa-deploy:environment    prod
pulumi config set opa-deploy:secret_id      DWE_DEPLOY_OPA
pulumi config set opa-deploy:cloud_provider aws
pulumi up
```

### Azure

```bash
cd pulumi
pulumi stack select prod
pulumi config set opa-deploy:environment    prod
pulumi config set opa-deploy:secret_id      DWE_DEPLOY_OPA
pulumi config set opa-deploy:key_vault_name my-keyvault
pulumi config set opa-deploy:resource_group my-resource-group
pulumi config set opa-deploy:subscription_id <sub-id>
pulumi config set opa-deploy:cloud_provider azure
pulumi up
```

### Smoke test

```bash
bash scripts/smoke_test.sh http://internal-lb:8181 my-client-token
```

---

## Observability

- Decision logs and status shipped to CloudWatch (AWS) or Log Analytics (Azure).
- Emails and `authz.access` person keys (such as employee IDs) in decision logs are replaced with `[masked]` (`opa/server/log_mask.rego`). Request paths are logged as sent, so never put either in the URL path.
- Metrics at `:8282/metrics`.
- Recommended alerts:
  - Unhealthy LB backends.
  - Any bundle not activated for more than 10 minutes (OPA status logs `bundle_loaded=false`).
  - p99 latency > 50 ms on port 8181.
  - 5xx spike.

---

## Architecture

```
Identity provider ──(5 user attributes)──▶ Client app ──POST /v1/data/authz/allow──▶ Internal LB :8181
                                                                                               │
                                                                                     OPA VMs (2+, private subnets)
                                                                                               │ polls every 30–60 s
                                            S3 / Azure Blob ──────────────────────────────────┘
                                               opa/policy/bundle.tar.gz       (CI writes)
                                               opa/data/shared/bundle.tar.gz  (pipeline writes)
                                               opa/data/systems/<sys>/...     (pipeline writes, one per system)
```

OPA loads each path as a **separate signed bundle**. A broken upload for one system cannot affect the others.

---

## Assumptions

| Item | Assumption |
|---|---|
| Pulumi language | Python (following DWE convention) |
| VM OS | Ubuntu 22.04 LTS (DWE default; spec says AL2023 for AWS) |
| Default instance count | 2 |
| Instance types | t3.small (AWS), Standard_B2s (Azure) |
| OPA runtime | Docker Compose on each VM — same image as local dev (`openpolicyagent/opa:0.68.0`), managed by systemd |
| OPA version | 0.68.0 (pinned in `copier.yml`; Docker image pulled at VM boot) |
| IMDSv2 (AWS) | Required on launch template; OPA metadata_credentials may not support it — open issue, see `opa-config.aws.yaml.tmpl` |
| Global admins | Respect per-system `deny` (do not bypass it) |
| Azure storage | Single container `opa` with path prefixes matching S3 layout |
| Azure storage scoping | Storage Blob Data Reader on the `opa` container for VMSS; CI/pipeline identity scoped via their own role assignments |
| Bundle signing | RS256 (private key in Secrets Manager/Key Vault; public key in OPA config) |
| Client token storage | In the main DWE_DEPLOY_OPA secret as `OPA_CLIENT_TOKENS` (comma-separated) |
