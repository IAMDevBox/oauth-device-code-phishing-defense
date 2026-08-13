#!/usr/bin/env bash
#
# Lists every client in a Keycloak realm that has the device authorization
# grant enabled, so you know exactly what will break before you disable it
# realm-wide.
#
# Usage:
#   ./audit-device-code-clients.sh --realm myrealm
#
# Required environment variables:
#   KEYCLOAK_URL, KEYCLOAK_ADMIN_CLIENT_ID, KEYCLOAK_ADMIN_CLIENT_SECRET
#
# Full guide: https://iamdevbox.com/posts/oauth-device-code-flow-security-prevent-device-code-phishing/

set -euo pipefail

REALM=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --realm) REALM="$2"; shift 2 ;;
        -h|--help) echo "Usage: $0 --realm <realm-name>" >&2; exit 1 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

[[ -z "$REALM" ]] && { echo "Usage: $0 --realm <realm-name>" >&2; exit 1; }
: "${KEYCLOAK_URL:?KEYCLOAK_URL must be set}"
: "${KEYCLOAK_ADMIN_CLIENT_ID:?KEYCLOAK_ADMIN_CLIENT_ID must be set}"
: "${KEYCLOAK_ADMIN_CLIENT_SECRET:?KEYCLOAK_ADMIN_CLIENT_SECRET must be set}"

TOKEN=$(curl -sf -X POST \
    "${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/token" \
    -d "grant_type=client_credentials" \
    -d "client_id=${KEYCLOAK_ADMIN_CLIENT_ID}" \
    -d "client_secret=${KEYCLOAK_ADMIN_CLIENT_SECRET}" \
    | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

echo "Fetching clients for realm ${REALM}..."
curl -sf -H "Authorization: Bearer ${TOKEN}" \
    "${KEYCLOAK_URL}/admin/realms/${REALM}/clients?max=1000" \
| python3 -c '
import sys, json

clients = json.load(sys.stdin)
flagged = [
    c for c in clients
    if c.get("attributes", {}).get("oauth2.device.authorization.grant.enabled") == "true"
]

if not flagged:
    print("No clients have the device authorization grant explicitly enabled.")
    print("(Note: if the realm-level toggle is on, clients without an explicit override may still use it.)")
    sys.exit(0)

print(f"{len(flagged)} client(s) with device authorization grant enabled:\n")
for c in flagged:
    print(f"  - {c.get(\"clientId\")}  (id: {c.get(\"id\")}, enabled: {c.get(\"enabled\")})")
'
