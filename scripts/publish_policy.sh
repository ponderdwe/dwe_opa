#!/usr/bin/env bash
# publish_policy.sh
# CI script: test, build, sign and upload the shared+per-system policy bundle.
# Steps 1–3 also run on every PR; step 4 onwards only on merge to main.
#
# Required env vars:
#   GIT_SHA              — set by CI
#   OPA_SIGNING_KEY_ID   — AWS: Secrets Manager secret ID containing the RS256 private key
#                          Azure: Key Vault secret name
#   CLOUD                — "aws" or "azure"
#   AWS_REGION           — (AWS only)
#   S3_BUCKET            — (AWS only) bucket name
#   AZURE_STORAGE_ACCOUNT— (Azure only)
#   CI_DEPLOY            — set to "true" to run upload; omit for PR-only checks
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OPA_DIR="$REPO_DIR/opa"
cd "$OPA_DIR"

echo "=== Step 1: Format check ==="
opa fmt --diff --fail policies/

echo "=== Step 2: Strict check ==="
opa check --strict policies/

echo "=== Step 3: Tests ==="
opa test policies/ server/ tests/ testdata/ -v

if [[ "${CI_DEPLOY:-false}" != "true" ]]; then
    echo "PR mode — skipping build and upload."
    exit 0
fi

echo "=== Step 4: Fetch signing key ==="
TMPKEY="$(mktemp)"
trap 'rm -f "$TMPKEY"' EXIT

if [[ "${CLOUD:-aws}" == "azure" ]]; then
    az keyvault secret show \
        --vault-name "$AZURE_KEY_VAULT" \
        --name "$OPA_SIGNING_KEY_ID" \
        --query value -o tsv > "$TMPKEY"
else
    aws secretsmanager get-secret-value \
        --secret-id "$OPA_SIGNING_KEY_ID" \
        --region "$AWS_REGION" \
        --query SecretString \
        --output text | jq -r '.OPA_SIGNING_PRIVATE_KEY' > "$TMPKEY"
fi

echo "=== Step 5: Build and sign bundle ==="
BUNDLE="$(mktemp --suffix=.tar.gz)"
BUNDLE_DIR="$(mktemp -d)"
trap 'rm -f "$TMPKEY" "$BUNDLE"; rm -rf "$BUNDLE_DIR"' EXIT

# Declare that this bundle owns only `authz`. Without a manifest OPA assumes it owns
# everything, which overlaps the data bundles, and refuses to activate it.
cp -R policies/. "$BUNDLE_DIR"
echo '{"roots":["authz"]}' > "$BUNDLE_DIR/.manifest"

# Tests are left out: their packages (e.g. authz_test) are outside that root.
opa build -b "$BUNDLE_DIR" \
    --ignore '*_test.rego' \
    --revision "${GIT_SHA:-dev}" \
    --signing-key "$TMPKEY" \
    --signing-alg RS256 \
    -o "$BUNDLE"

echo "=== Step 6: Upload ==="
if [[ "${CLOUD:-aws}" == "azure" ]]; then
    az storage blob upload \
        --account-name "$AZURE_STORAGE_ACCOUNT" \
        --container-name opa \
        --name policy/bundle.tar.gz \
        --file "$BUNDLE" \
        --overwrite
else
    aws s3 cp "$BUNDLE" "s3://${S3_BUCKET}/opa/policy/bundle.tar.gz" \
        --region "$AWS_REGION"
fi

echo "=== Done — policy bundle uploaded ==="
