#!/usr/bin/env bash
# The audit log against someone with full write access to the database.
#
#   1. Record some decisions, checkpoint the chain, and verify it: intact.
#   2. Attack 1: flip a "deny" to an "allow" in place. The verifier names the edited entry.
#   3. Attack 2: do it again, but recompute every hash after the edit so the chain links up. The chain alone
#      would pass; the signed checkpoint does not.
#
# Runs as its own Compose project on its own ports and removes everything at the end.
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_PROJECT_NAME=policy-engine-demo APP_PORT=18081 DB_PORT=15434
source scripts/api.sh

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
report() {
  local r
  r="$(api GET /api/audit/verification)"
  if echo "$r" | grep -q '"intact":true'; then
    echo "  verifier: intact, $(echo "$r" | num entriesChecked) entries checked"
  else
    echo "  verifier: BROKEN, $(echo "$r" | str kind) at entry $(echo "$r" | sed -E 's/.*"seq":([0-9]+).*/\1/')"
    echo "            $(echo "$r" | str detail)"
  fi
}

say "Starting a throwaway stack"
docker compose up -d --build --wait >/dev/null 2>&1
trap 'docker compose down -v >/dev/null 2>&1' EXIT

created="$(admin POST /admin/tenants '{"name":"acme"}')"
key="$(echo "$created" | str apiKey)"
tenant="$(echo "$created" | str id)"
approval_example
api PUT /api/users/bola '{"roles":[],"attributes":{"region":"abuja"}}' >/dev/null

decide ada invoice:approve invoice/INV-1 >/dev/null
denied="$(decide bola invoice:approve invoice/INV-1)"
target="$(echo "$denied" | num auditSeq)"
decide ada invoice:approve invoice/INV-1 >/dev/null
signed="$(api POST /api/audit/checkpoints | num seq)"

say "1. Bola was refused an approval; that refusal is entry $target. The chain is checkpointed at entry $signed."
report

say "2. Attack: as the database superuser, with triggers off, rewrite entry $target to say Bola was allowed"
psql_db <<SQL
set session_replication_role = replica;
update audit_entries
   set payload = replace(replace(payload, '"decision":"deny"', '"decision":"allow"'),
                         '"reason":"no_matching_allow"', '"reason":"allowed"')
 where tenant_id = '$tenant' and seq = $target;
SQL
report

say "3. Attack: recompute every hash from entry $target on and move the head, so the chain links up again"
psql_db <<SQL
set session_replication_role = replica;
set app.demo_tenant = '$tenant';
set app.demo_from = '$target';
do \$\$
declare
  t    uuid   := current_setting('app.demo_tenant')::uuid;
  prev bytea;
  h    bytea;
  r    record;
begin
  select entry_hash into prev from audit_entries
   where tenant_id = t and seq = current_setting('app.demo_from')::bigint - 1;
  for r in select * from audit_entries
            where tenant_id = t and seq >= current_setting('app.demo_from')::bigint order by seq loop
    -- audit_entry_hash is the same public function the service uses: the format is no secret.
    h := audit_entry_hash(r.tenant_id, r.seq, prev, r.occurred_at, r.type, r.actor, r.payload);
    update audit_entries set prev_hash = prev, entry_hash = h where tenant_id = t and seq = r.seq;
    prev := h;
  end loop;
  update audit_heads set entry_hash = prev where tenant_id = t;
end
\$\$;
SQL
report

cat <<OUT

What stopped attack 3 is the checkpoint: its Ed25519 signature covers entry $signed's hash, and the signing key
is not in the database. What would not have been caught: rewriting only entries after the newest checkpoint, or
deleting checkpoints along with entries, by someone who can also hide that they existed. Copying checkpoints
somewhere the database's owner cannot write closes that gap; see "Threat model" in the README.
OUT
