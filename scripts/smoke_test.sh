#!/usr/bin/env bash
# smoke_test.sh <endpoint> <token>
# Runs allow/deny checks against a live OPA endpoint after deploy.
# Exits non-zero if any assertion fails.
#
# Usage:
#   smoke_test.sh http://internal-lb:8181 my-client-token
set -euo pipefail

ENDPOINT="${1:-http://localhost:8181}"
TOKEN="${2:-dev-token-change-me}"

PASS=0
FAIL=0

check() {
    local label="$1"
    local expect="$2"   # "true" or "false"
    local payload="$3"

    result=$(curl -sf \
        -X POST "${ENDPOINT}/v1/data/authz/allow" \
        -H "Authorization: Bearer ${TOKEN}" \
        -H "Content-Type: application/json" \
        -d "$payload" | jq -r '.result // false')

    if [[ "$result" == "$expect" ]]; then
        echo "  PASS: $label"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: $label — expected $expect, got $result"
        FAIL=$((FAIL + 1))
    fi
}

echo "=== Health check ==="
curl -sf "${ENDPOINT}/health" > /dev/null && echo "  PASS: /health" || { echo "  FAIL: /health"; FAIL=$((FAIL + 1)); }

echo ""
echo "=== example_system allow/deny ==="

check "Principal reads reports (allow)" "true" '{
  "input": {
    "user": {"email":"alice@example.org","school_role":"Principal","school":"school-a","gradespan":"K-5","region":"west","team":"curriculum"},
    "action": "read",
    "resource": {"system":"example_system","id":"reports"}
  }
}'

check "Teacher reads reports (allow)" "true" '{
  "input": {
    "user": {"email":"bob@example.org","school_role":"Teacher","school":"school-a","gradespan":"K-5","region":"west","team":"curriculum"},
    "action": "read",
    "resource": {"system":"example_system","id":"reports"}
  }
}'

check "Teacher edits reports (deny)" "false" '{
  "input": {
    "user": {"email":"bob@example.org","school_role":"Teacher","school":"school-a","gradespan":"K-5","region":"west","team":"curriculum"},
    "action": "edit",
    "resource": {"system":"example_system","id":"reports"}
  }
}'

check "Principal reads district-reports west (allow)" "true" '{
  "input": {
    "user": {"email":"alice@example.org","school_role":"Principal","school":"school-a","gradespan":"K-5","region":"west","team":"curriculum"},
    "action": "read",
    "resource": {"system":"example_system","id":"district-reports"}
  }
}'

check "Principal reads district-reports north (deny — where fails)" "false" '{
  "input": {
    "user": {"email":"alice@example.org","school_role":"Principal","school":"school-a","gradespan":"K-5","region":"north","team":"curriculum"},
    "action": "read",
    "resource": {"system":"example_system","id":"district-reports"}
  }
}'

check "Unknown system (deny)" "false" '{
  "input": {
    "user": {"email":"alice@example.org","school_role":"Principal","school":"school-a","gradespan":"K-5","region":"west","team":"curriculum"},
    "action": "read",
    "resource": {"system":"ghost_system","id":"anything"}
  }
}'

echo ""
echo "=== API lock-down: write endpoints must be refused ==="
status=$(curl -s -o /dev/null -w "%{http_code}" \
    -X PUT "${ENDPOINT}/v1/policies/my-policy" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: text/plain" \
    -d 'package x')
if [[ "$status" == "403" || "$status" == "401" ]]; then
    echo "  PASS: PUT /v1/policies refused (HTTP $status)"
    PASS=$((PASS + 1))
else
    echo "  FAIL: PUT /v1/policies returned HTTP $status (expected 401 or 403)"
    FAIL=$((FAIL + 1))
fi

echo ""
echo "=== Results: ${PASS} passed, ${FAIL} failed ==="
[[ "$FAIL" -eq 0 ]]
