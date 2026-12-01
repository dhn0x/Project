#!/usr/bin/env bash
# Generate a one-time enrollment token for a customer/site via the master API.
# Requires an operator session with the agent.enroll permission. See docs/08, docs/25.
set -euo pipefail

SITE_ID="${1:?usage: enroll-agent.sh <SITE_ID> [CUSTOMER_ID]}"
CUSTOMER_ID="${2:-}"
MASTER="${SUPERPOWER_MASTER:-https://master.example.com}"
TOKEN="${SUPERPOWER_API_TOKEN:?set SUPERPOWER_API_TOKEN to an operator session JWT}"

# Infer customer from site if not provided (SITE-<CUST>-<LOC> convention).
if [[ -z "$CUSTOMER_ID" ]]; then
  CUSTOMER_ID="CUSTOMER-$(echo "$SITE_ID" | cut -d- -f2)"
fi

echo "Requesting enrollment token for ${CUSTOMER_ID} / ${SITE_ID} ..."
curl -fsS -X POST "${MASTER}/api/v1/agents/enroll" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"customer_id\":\"${CUSTOMER_ID}\",\"site_id\":\"${SITE_ID}\"}" \
  | tee /dev/stderr

echo
echo "Token is single-use and expires (default 1h). Install the agent and run:"
echo "  Linux:   superpower-agent enroll --server ${MASTER} --token <TOKEN>"
echo "  Windows: .\\install-agent.ps1 -Server ${MASTER} -Token <TOKEN>"
