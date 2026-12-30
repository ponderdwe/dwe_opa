#!/usr/bin/env bash
# new_system.sh <name>
# Creates a new system scaffold from _template and prints the Pulumi config
# command to register it. Run from the repo root.
set -euo pipefail

NAME="${1:-}"
if [[ -z "$NAME" ]]; then
    echo "Usage: $0 <system_name>"
    echo "  system_name must be lowercase letters, digits and underscores"
    exit 1
fi

if [[ ! "$NAME" =~ ^[a-z][a-z0-9_]*$ ]]; then
    echo "Error: system name must start with a lowercase letter and contain only [a-z0-9_]"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OPA_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

POLICY_SRC="$OPA_DIR/policies/authz/systems/_template"
POLICY_DST="$OPA_DIR/policies/authz/systems/$NAME"
DATA_SRC="$OPA_DIR/data/systems/_template"
DATA_DST="$OPA_DIR/data/systems/$NAME"

for dir in "$POLICY_DST" "$DATA_DST"; do
    if [[ -d "$dir" ]]; then
        echo "Error: $dir already exists"
        exit 1
    fi
done

# Copy policy template, replace TEMPLATE placeholder
cp -r "$POLICY_SRC" "$POLICY_DST"
sed -i.bak "s/TEMPLATE/$NAME/g" "$POLICY_DST/policy.rego" "$POLICY_DST/policy_test.rego"
rm -f "$POLICY_DST"/*.bak

# Copy data template
cp -r "$DATA_SRC" "$DATA_DST"

echo ""
echo "Created:"
echo "  $POLICY_DST/policy.rego"
echo "  $POLICY_DST/policy_test.rego"
echo "  $DATA_DST/data.json"
echo ""
echo "Next steps:"
echo ""
echo "  1. Edit $DATA_DST/data.json — fill in school_role_to_system and resources."
echo ""
echo "  2. If the shared RBAC is not enough, edit $POLICY_DST/policy.rego."
echo ""
echo "  3. Add the system to your Pulumi stack config (replace 'prod' as needed):"
echo ""
echo "     cd pulumi"
echo "     CURRENT=\$(pulumi config get opa-deploy:systems --stack prod 2>/dev/null || echo '')"
echo "     pulumi config set opa-deploy:systems \"\${CURRENT:+\${CURRENT},}$NAME\" --stack prod"
echo ""
echo "  4. Run opa test to verify:"
echo ""
echo "     cd \$(dirname \$0)/.."
echo "     opa test policies/ server/ tests/ testdata/ -v"
echo ""
echo "  5. Deploy:"
echo ""
echo "     cd pulumi && pulumi up --stack prod"
