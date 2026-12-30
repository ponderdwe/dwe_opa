#!/usr/bin/env bash
# publish_data.sh <shared|system> [system_name] <data.json>
# Data-pipeline script: validate, diff-guard, wrap, sign and upload a data bundle.
#
# Examples:
#   publish_data.sh shared               data/shared/data.json
#   publish_data.sh system example_system data/systems/example_system/data.json
#
# Required env vars (same as publish_policy.sh):
#   PIPELINE_RUN_ID       — set by Airflow/CI, used as the bundle revision
#   OPA_SIGNING_KEY_ID
#   CLOUD                 — "aws" or "azure"
#   AWS_REGION            (AWS)
#   S3_BUCKET             (AWS)
#   AZURE_STORAGE_ACCOUNT (Azure)
#   AZURE_KEY_VAULT       (Azure)
#
# Airflow DAG stub:
#   Call this script from a BashOperator with:
#     PIPELINE_RUN_ID={{ run_id }}
#     data.json produced by the RBAC-tool export task
#   The DAG task needs:
#     - Write access to S3 opa/data/* (AWS) or Blob opa/data/* (Azure)
#     - Read access to the OPA signing key secret
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OPA_DIR="$REPO_DIR/opa"

KIND="${1:-}"        # "shared" or "system"
if [[ "$KIND" == "system" ]]; then
    SYS_NAME="${2:-}"
    DATA_FILE="${3:-}"
    [[ -z "$SYS_NAME" || -z "$DATA_FILE" ]] && { echo "Usage: $0 system <name> <data.json>"; exit 1; }
    SCHEMA="$OPA_DIR/schemas/system.data.schema.json"
    BUNDLE_PATH_AWS="opa/data/systems/${SYS_NAME}/bundle.tar.gz"
    BUNDLE_PATH_AZURE="data/systems/${SYS_NAME}/bundle.tar.gz"
    BUNDLE_ROOT="systems/${SYS_NAME}"
    CURRENT_PATH_AWS="s3://${S3_BUCKET:-bucket}/opa/data/systems/${SYS_NAME}/bundle.tar.gz"
elif [[ "$KIND" == "shared" ]]; then
    DATA_FILE="${2:-}"
    [[ -z "$DATA_FILE" ]] && { echo "Usage: $0 shared <data.json>"; exit 1; }
    SCHEMA="$OPA_DIR/schemas/shared.data.schema.json"
    BUNDLE_PATH_AWS="opa/data/shared/bundle.tar.gz"
    BUNDLE_PATH_AZURE="data/shared/bundle.tar.gz"
    BUNDLE_ROOT="shared"
    CURRENT_PATH_AWS="s3://${S3_BUCKET:-bucket}/opa/data/shared/bundle.tar.gz"
else
    echo "Usage: $0 <shared|system> [system_name] <data.json>"
    exit 1
fi

echo "=== Step 1: Validate schema ==="
if command -v ajv &>/dev/null; then
    ajv validate -s "$SCHEMA" -d "$DATA_FILE"
elif command -v python3 &>/dev/null; then
    python3 -c "
import json, sys, jsonschema
schema = json.load(open('$SCHEMA'))
data   = json.load(open('$DATA_FILE'))
jsonschema.validate(data, schema)
print('Schema valid')
"
else
    echo "Warning: neither ajv nor jsonschema found — skipping schema validation"
fi

echo "=== Step 2: Validate where-keys against shared attributes ==="
if [[ "$KIND" == "system" ]]; then
    python3 - "$OPA_DIR/data/shared/data.json" "$DATA_FILE" << 'EOF'
import json, sys
shared = json.load(open(sys.argv[1]))
system = json.load(open(sys.argv[2]))
allowed = set(shared["attributes"])
errors = []
for rid, levels in system.get("resources", {}).items():
    for level, rules in levels.items():
        for rule in rules:
            for attr in rule.get("where", {}).keys():
                if attr not in allowed:
                    errors.append(f"resource '{rid}' level '{level}': where-key '{attr}' not in shared.attributes")
if errors:
    for e in errors:
        print("ERROR:", e)
    sys.exit(1)
print("where-keys valid")
EOF
fi

echo "=== Step 3: Diff guard ==="
TMPDIR_CURRENT="$(mktemp -d)"
CURRENT_OK=false
if [[ "${CLOUD:-aws}" == "azure" ]]; then
    az storage blob download \
        --account-name "${AZURE_STORAGE_ACCOUNT:-}" \
        --container-name opa \
        --name "$BUNDLE_PATH_AZURE" \
        --file "$TMPDIR_CURRENT/current.tar.gz" 2>/dev/null && CURRENT_OK=true || true
else
    aws s3 cp "$CURRENT_PATH_AWS" "$TMPDIR_CURRENT/current.tar.gz" 2>/dev/null && CURRENT_OK=true || true
fi

if [[ "$CURRENT_OK" == "true" ]]; then
    python3 - << EOF
import tarfile, json, sys

def load_data(path):
    with tarfile.open(path) as t:
        for m in t.getmembers():
            if m.name.endswith("data.json"):
                data = json.load(t.extractfile(m))
                # opa build nests the data under the bundle root
                for part in "$BUNDLE_ROOT".split("/"):
                    data = data.get(part, {})
                return data
    return {}

current = load_data("$TMPDIR_CURRENT/current.tar.gz")
incoming = json.load(open("$DATA_FILE"))

def count_entries(d):
    n = 0
    for key in ("resources", "school_role_to_system"):
        n += len(d.get(key, {}))
    return n

c = count_entries(current)
i = count_entries(incoming)
if c > 0 and i < c * 0.9:
    print(f"ERROR: diff-guard triggered — incoming has {i} entries vs current {c} (>10% drop)")
    sys.exit(1)
print(f"Diff guard OK: {c} → {i} entries")
EOF
fi
rm -rf "$TMPDIR_CURRENT"

echo "=== Step 4: Fetch signing key ==="
TMPKEY="$(mktemp)"
trap 'rm -f "$TMPKEY"' EXIT

if [[ "${CLOUD:-aws}" == "azure" ]]; then
    az keyvault secret show \
        --vault-name "${AZURE_KEY_VAULT:-}" \
        --name "${OPA_SIGNING_KEY_ID:-opa-signing-key}" \
        --query value -o tsv > "$TMPKEY"
else
    aws secretsmanager get-secret-value \
        --secret-id "${OPA_SIGNING_KEY_ID:-opa-signing-key}" \
        --region "${AWS_REGION:-us-east-1}" \
        --query SecretString \
        --output text | jq -r '.OPA_SIGNING_PRIVATE_KEY' > "$TMPKEY"
fi

echo "=== Step 5: Wrap data.json into a signed bundle ==="
TMPBUNDLE_DIR="$(mktemp -d)"
TMPBUNDLE="$(mktemp --suffix=.tar.gz)"
trap 'rm -f "$TMPKEY" "$TMPBUNDLE"; rm -rf "$TMPBUNDLE_DIR"' EXIT

# The data must sit under the bundle root: data.json in systems/<name>/ → data.systems.<name>
mkdir -p "$TMPBUNDLE_DIR/$BUNDLE_ROOT"
cp "$DATA_FILE" "$TMPBUNDLE_DIR/$BUNDLE_ROOT/data.json"
cat > "$TMPBUNDLE_DIR/.manifest" << MANIFEST
{"revision":"${PIPELINE_RUN_ID:-dev}","roots":["${BUNDLE_ROOT}"]}
MANIFEST

opa build -b "$TMPBUNDLE_DIR" \
    --revision "${PIPELINE_RUN_ID:-dev}" \
    --signing-key "$TMPKEY" \
    --signing-alg RS256 \
    -o "$TMPBUNDLE"

echo "=== Step 6: Upload ==="
if [[ "${CLOUD:-aws}" == "azure" ]]; then
    az storage blob upload \
        --account-name "${AZURE_STORAGE_ACCOUNT:-}" \
        --container-name opa \
        --name "$BUNDLE_PATH_AZURE" \
        --file "$TMPBUNDLE" \
        --overwrite
else
    aws s3 cp "$TMPBUNDLE" "s3://${S3_BUCKET}/${BUNDLE_PATH_AWS}" \
        --region "${AWS_REGION:-us-east-1}"
fi

echo "=== Done — data bundle uploaded: $BUNDLE_PATH_AWS ==="
