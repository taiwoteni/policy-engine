# Helpers for the scripts in this folder. Source it; don't run it.
# shellcheck shell=bash

base="http://localhost:${APP_PORT:-8080}"
admin_key="${POLICY_ADMIN_KEY:-local-admin-key}"
key="" # a tenant's API key, set by the script once it has one

# admin METHOD PATH [JSON]: an operator call, with the admin key.
admin() {
  curl -fsS -X "$1" "$base$2" -H "X-Admin-Key: $admin_key" -H 'Content-Type: application/json' ${3:+-d "$3"}
}

# api METHOD PATH [JSON]: a tenant call, with $key.
api() {
  curl -fsS -X "$1" "$base$2" -H "X-Api-Key: $key" -H 'Content-Type: application/json' ${3:+-d "$3"}
}

# str NAME / num NAME: pull one field out of the JSON on stdin (good enough for these flat responses).
str() { sed -E "s/.*\"$1\":\"([^\"]*)\".*/\1/"; }
num() { sed -E "s/.*\"$1\":([0-9]+).*/\1/"; }

# decide PRINCIPAL ACTION RESOURCE: ask for a decision.
decide() {
  api POST /api/decisions "{\"principal\":\"$1\",\"action\":\"$2\",\"resource\":\"$3\"}"
}

# The README's example: an approver in Lagos with a 5,000 limit, an invoice, and the policy that uses them.
approval_example() {
  api PUT /api/roles/approver '{"description":"Approves invoices"}' >/dev/null
  api PUT /api/users/ada '{"roles":["approver"],"attributes":{"approvalLimit":5000,"region":"lagos"}}' >/dev/null
  api PUT /api/resources/invoice/INV-1 '{"attributes":{"amount":4000,"region":"lagos"}}' >/dev/null
  api PUT /api/policies/approve-under-limit '{
    "effect": "allow", "actions": ["invoice:approve"], "resources": ["invoice/*"], "roles": ["approver"],
    "when": {"all": [{"lt": ["resource.amount", "principal.approvalLimit"]},
                     {"eq": ["resource.region", "principal.region"]}]}}' >/dev/null
}

# psql_db [ARGS]: psql in the database container as its superuser. Reads SQL from stdin.
psql_db() {
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -q -U "${POSTGRES_USER:-app}" -d "${POSTGRES_DB:-app}" "$@"
}
