#!/usr/bin/env bash
# Creates a demo tenant with the README's example and a few decisions, and prints its API key.
# Needs the stack running: make up && make seed
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/api.sh

created="$(admin POST /admin/tenants "{\"name\":\"demo-$(date +%s)\"}")"
key="$(echo "$created" | str apiKey)"
tenant="$(echo "$created" | str id)"

approval_example
api PUT /api/roles/viewer '{"description":"Reads invoices"}' >/dev/null
api PUT /api/users/bola '{"roles":["viewer"],"attributes":{"region":"abuja"}}' >/dev/null
api PUT /api/resources/invoice/INV-2 '{"attributes":{"amount":12000,"region":"lagos","flagged":true}}' >/dev/null
api PUT /api/policies/read-invoices \
  '{"effect":"allow","actions":["invoice:read"],"resources":["invoice/*"],"roles":["viewer","approver"]}' >/dev/null
# Not every invoice has a "flagged" attribute. Without the "has" guard this deny would error on those
# and, failing closed, deny everything (reason "deny_errored").
api PUT /api/policies/block-flagged \
  '{"effect":"deny","actions":["invoice:*"],"resources":["invoice/*"],
    "when":{"all":[{"has":"resource.flagged"},{"eq":["resource.flagged",true]}]}}' \
  >/dev/null

decide ada invoice:approve invoice/INV-1 >/dev/null
decide ada invoice:approve invoice/INV-2 >/dev/null
decide bola invoice:read invoice/INV-1 >/dev/null
decide bola invoice:approve invoice/INV-1 >/dev/null

cat <<OUT
Seeded tenant $tenant.
Its API key (shown once; keep it): $key

Try:
  export POLICY_API_KEY=$key
  curl -s $base/api/decisions -H "X-Api-Key: \$POLICY_API_KEY" -H 'Content-Type: application/json' \\
    -d '{"principal":"ada","action":"invoice:approve","resource":"invoice/INV-1"}'
  curl -s $base/api/audit/verification -H "X-Api-Key: \$POLICY_API_KEY"
OUT
