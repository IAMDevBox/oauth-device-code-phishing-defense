#!/usr/bin/env bash
#
# Audits Auth0 applications for the "Device Code" grant type and removes it
# from any application that doesn't explicitly need it, via the Management API.
#
# Usage:
#   ./remove-device-code-grant.sh --domain your-tenant.auth0.com --audit
#   ./remove-device-code-grant.sh --domain your-tenant.auth0.com --client-id abc123 --apply
#
# Required environment variables:
#   AUTH0_MGMT_CLIENT_ID, AUTH0_MGMT_CLIENT_SECRET
#   (a Machine-to-Machine application authorized for the Management API with
#    the read:clients and update:clients scopes)
#
# Full guide: https://iamdevbox.com/posts/oauth-device-code-flow-security-prevent-device-code-phishing/

set -euo pipefail

DOMAIN=""
CLIENT_ID=""
MODE="audit"   # audit | apply

usage() {
    cat >&2 <<EOF
Usage:
  $0 --domain <tenant>.auth0.com --audit
  $0 --domain <tenant>.auth0.com --client-id <id> --apply
EOF
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) DOMAIN="$2"; shift 2 ;;
        --client-id) CLIENT_ID="$2"; shift 2 ;;
        --audit) MODE="audit"; shift ;;
        --apply) MODE="apply"; shift ;;
        -h|--help) usage ;;
        *) echo "Unknown argument: $1" >&2; usage ;;
    esac
done

[[ -z "$DOMAIN" ]] && usage
: "${AUTH0_MGMT_CLIENT_ID:?AUTH0_MGMT_CLIENT_ID must be set}"
: "${AUTH0_MGMT_CLIENT_SECRET:?AUTH0_MGMT_CLIENT_SECRET must be set}"

echo "Requesting Management API token for ${DOMAIN}..."
MGMT_TOKEN=$(curl -sf -X POST "https://${DOMAIN}/oauth/token" \
    -H "Content-Type: application/json" \
    -d "{\"client_id\":\"${AUTH0_MGMT_CLIENT_ID}\",\"client_secret\":\"${AUTH0_MGMT_CLIENT_SECRET}\",\"audience\":\"https://${DOMAIN}/api/v2/\",\"grant_type\":\"client_credentials\"}" \
    | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

if [[ "$MODE" == "audit" ]]; then
    echo "Auditing all applications for the 'Device Code' grant type..."
    curl -sf -H "Authorization: Bearer ${MGMT_TOKEN}" \
        "https://${DOMAIN}/api/v2/clients?fields=client_id,name,grant_types&include_fields=true" \
    | python3 -c '
import sys, json

clients = json.load(sys.stdin)
flagged = [c for c in clients if "urn:ietf:params:oauth:grant-type:device_code" in c.get("grant_types", [])]

if not flagged:
    print("No applications currently have the device_code grant type enabled.")
    sys.exit(0)

print(f"{len(flagged)} application(s) with device_code grant enabled:\n")
for c in flagged:
    print(f"  - {c[\"name\"]}  (client_id: {c[\"client_id\"]})")
print("\nRe-run with --client-id <id> --apply to remove the grant from a specific application.")
'
    exit 0
fi

# --apply mode
[[ -z "$CLIENT_ID" ]] && { echo "ERROR: --client-id is required with --apply" >&2; exit 1; }

echo "Fetching current grant_types for client ${CLIENT_ID}..."
CURRENT_GRANTS=$(curl -sf -H "Authorization: Bearer ${MGMT_TOKEN}" \
    "https://${DOMAIN}/api/v2/clients/${CLIENT_ID}?fields=grant_types&include_fields=true" \
    | python3 -c "import sys,json; print(json.dumps(json.load(sys.stdin).get('grant_types', [])))")

echo "Current grant types: ${CURRENT_GRANTS}"

NEW_GRANTS=$(python3 -c "
import json
grants = json.loads('${CURRENT_GRANTS}')
filtered = [g for g in grants if g != 'urn:ietf:params:oauth:grant-type:device_code']
print(json.dumps(filtered))
")

if [[ "$NEW_GRANTS" == "$CURRENT_GRANTS" ]]; then
    echo "device_code grant type was not present — nothing to change."
    exit 0
fi

echo "Removing device_code grant. New grant_types: ${NEW_GRANTS}"
HTTP_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" -X PATCH \
    -H "Authorization: Bearer ${MGMT_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "{\"grant_types\": ${NEW_GRANTS}}" \
    "https://${DOMAIN}/api/v2/clients/${CLIENT_ID}")

echo "PATCH returned HTTP ${HTTP_STATUS}"
if [[ "$HTTP_STATUS" != "200" ]]; then
    echo "ERROR: update failed" >&2
    exit 1
fi

echo "OK: device_code grant removed from client ${CLIENT_ID}."
