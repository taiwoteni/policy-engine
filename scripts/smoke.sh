#!/usr/bin/env bash
# Builds the image, starts app and Postgres, makes decisions, changes a policy, checks and checkpoints the audit
# log, runs the verifier command, then stops everything. Runs as its own Compose project on its own ports, so a
# dev stack and its data are never touched.
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_PROJECT_NAME=policy-engine-smoke APP_PORT=18080 DB_PORT=15433
source scripts/api.sh

docker compose up -d --build --wait
trap 'docker compose down -v' EXIT

curl -fsS "$base/actuator/health" | grep -q '"status":"UP"'
curl -fsS "$base/v3/api-docs" >/dev/null
key="$(admin POST /admin/tenants '{"name":"smoke"}' | str apiKey)"
approval_example

first="$(decide ada invoice:approve invoice/INV-1)"
echo "$first" | grep -q '"decision":"allow"'
echo "$first" | grep -q '"statement":"approve-under-limit"'
decide ada invoice:approve invoice/INV-1 | grep -q '"cached":true'

api PUT /api/policies/freeze '{"effect":"deny","actions":["invoice:*"],"resources":["invoice/*"]}' >/dev/null
decide ada invoice:approve invoice/INV-1 | grep -q '"statement":"freeze"'

api GET /api/audit/verification | grep -q '"intact":true'
api POST /api/audit/checkpoints | grep -q '"keyId"'
verified="$(docker compose run --rm --no-deps app verify-audit 2>&1)"
echo "$verified" | grep -q '1 of 1 tenants intact'

echo "smoke test passed: decisions, cache, policy change, audit verification, checkpoint and verify command"
