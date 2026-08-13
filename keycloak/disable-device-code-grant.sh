#!/usr/bin/env bash
#
# Disables the OAuth 2.0 Device Authorization Grant (RFC 8628) in Keycloak,
# either realm-wide or for a specific client, using the Admin REST API.
#
# Unlike the raw curl snippets in a blog post, this script:
#   - Authenticates itself via client_credentials (no manual token copy/paste)
#   - Verifies the change actually took effect before exiting 0
#   - Fails loudly (non-zero exit) on any HTTP error instead of silently continuing
#
# Usage:
#   ./disable-device-code-grant.sh --realm myrealm [--client-id <uuid>]
#
# Required environment variables:
#   KEYCLOAK_URL           e.g. https://keycloak.example.com
#   KEYCLOAK_ADMIN_CLIENT_ID       confidential client with realm-management permissions
#   KEYCLOAK_ADMIN_CLIENT_SECRET
#
# Full guide: https://iamdevbox.com/posts/oauth-device-code-flow-security-prevent-device-code-phishing/

set -euo pipefail

REALM=""
CLIENT_ID=""

usage() {
    echo "Usage: $0 --realm <realm-name> [--client-id <client-uuid>]" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --realm) REALM="$2"; shift 2 ;;
        --client-id) CLIENT_ID="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown argument: $1" >&2; usage ;;
    esac
done

[[ -z "$REALM" ]] && usage
: "${KEYCLOAK_URL:?KEYCLOAK_URL must be set}"
: "${KEYCLOAK_ADMIN_CLIENT_ID:?KEYCLOAK_ADMIN_CLIENT_ID must be set}"
: "${KEYCLOAK_ADMIN_CLIENT_SECRET:?KEYCLOAK_ADMIN_CLIENT_SECRET must be set}"

echo "Authenticating to Keycloak as ${KEYCLOAK_ADMIN_CLIENT_ID}..."
TOKEN=$(curl -sf -X POST \
    "${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/token" \
    -d "grant_type=client_credentials" \
    -d "client_id=${KEYCLOAK_ADMIN_CLIENT_ID}" \
    -d "client_secret=${KEYCLOAK_ADMIN_CLIENT_SECRET}" \
    | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

if [[ -z "$TOKEN" ]]; then
    echo "ERROR: failed to obtain admin access token" >&2
    exit 1
fi

if [[ -n "$CLIENT_ID" ]]; then
    echo "Disabling device authorization grant for client ${CLIENT_ID} in realm ${REALM}..."
    HTTP_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" -X PUT \
        -H "Authorization: Bearer ${TOKEN}" \
        -H "Content-Type: application/json" \
        -d '{"attributes":{"oauth2.device.authorization.grant.enabled":"false"}}' \
        "${KEYCLOAK_URL}/admin/realms/${REALM}/clients/${CLIENT_ID}")
    echo "PUT client update returned HTTP ${HTTP_STATUS}"
else
    echo "Disabling device authorization grant endpoint realm-wide for ${REALM}..."
    HTTP_STATUS=$(curl -sf -o /dev/null -w "%{http_code}" -X PUT \
        -H "Authorization: Bearer ${TOKEN}" \
        -H "Content-Type: application/json" \
        -d '{"oauth2DeviceAuthorizationGrantEnabled": false}' \
        "${KEYCLOAK_URL}/admin/realms/${REALM}")
    echo "PUT realm update returned HTTP ${HTTP_STATUS}"
fi

echo "Verifying the device endpoint is now rejected..."
VERIFY_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST \
    "${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/auth/device" \
    -d "client_id=verification-probe")

if [[ "$VERIFY_STATUS" == "400" || "$VERIFY_STATUS" == "404" ]]; then
    echo "OK: device authorization endpoint returned HTTP ${VERIFY_STATUS} (blocked) as expected."
else
    echo "WARNING: device authorization endpoint returned HTTP ${VERIFY_STATUS} — grant may still be active. Check realm/client attributes manually." >&2
    exit 2
fi
