# policy-engine

[![CI](https://github.com/taiwoteni/policy-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/taiwoteni/policy-engine/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A multi-tenant authorization service: RBAC with attribute conditions, policies stored as data, and a tamper-evident audit log with signed checkpoints.

## The problem

In a multi-tenant product, authorization code is where a small mistake becomes a breach.
- One query that forgets its tenant filter shows a customer another customer's data.
- One rule that trips over a missing attribute grants access it was written to refuse.
- After an incident, the access log is only as trustworthy as it is hard to rewrite.

This project is one answer to all three:
- **Policies are data.** One pure decision function evaluates them and names the statement that decided.
- **Isolation is enforced twice.** The application filters by tenant, and Postgres row-level security filters again.
- **Every decision and change is recorded.** Entries go into a hash chain that a verifier can check and that signed checkpoints anchor.

## Architecture

```mermaid
flowchart LR
    caller([Tenant's service]) -->|X-Api-Key| filter[API key filter<br/>key → tenant]
    filter --> decisions[DecisionService<br/>cache keyed by policy version]
    filter --> store[Policy and directory<br/>services]
    decisions --> engine[PolicyEngine.decide<br/>pure, deny overrides]
    decisions --> audit[AuditLog<br/>one-statement append]
    store --> audit
    subgraph pg [PostgreSQL, row-level security per tenant]
        tenants[(tenants<br/>policy_version)]
        data[(policies, roles,<br/>users, resources)]
        chain[(audit_entries<br/>hash chain, append-only)]
        cps[(audit_checkpoints)]
    end
    decisions --> tenants
    decisions --> data
    store --> data
    audit --> chain
    signer[Checkpoints<br/>Ed25519, key off the DB] --> cps
    verifier[AuditVerifier<br/>API and CLI] --> chain
    verifier --> cps
```

A decision runs in one transaction, as a database role that row-level security applies to, with the tenant set:
1. Read the tenant's policy version, locking out concurrent changes.
2. Evaluate the policies, or reuse a cached decision for the same version and request.
3. Append the decision to the tenant's audit chain.
4. Commit. If the append fails, there's no decision.

More in [docs/architecture.md](docs/architecture.md).

### Policies

A policy is a JSON statement:

```json
{
  "effect": "allow",
  "actions": ["invoice:approve"],
  "resources": ["invoice/*"],
  "roles": ["approver"],
  "when": {"all": [
    {"lt": ["resource.amount", "principal.approvalLimit"]},
    {"eq": ["resource.region", "principal.region"]}
  ]}
}
```

- **Matching.** `actions` and `resources` take `*` wildcards. `roles` is optional.
- **Conditions.** `when` combines `all`, `any`, `not`, `has`, `eq`, `ne`, `lt`, `lte`, `gt`, `gte` and `in`.
- **Operands.** A string like `principal.region` reads an attribute from the `principal`, `resource` or `context` scope. `{"value": "..."}` is a literal string.
- **Combining.** A deny that applies beats any allow. With no applicable allow, the answer is deny.
- **Errors.** A condition that can't be evaluated, like a missing attribute or a type mismatch, never grants access:
  - an allow with an error doesn't apply;
  - a deny with an error denies, with the reason `deny_errored`.

  `all` and `any` stop at the first item that settles them, so `has` can guard an optional attribute: `{"all": [{"has": "resource.flagged"}, {"eq": ["resource.flagged", true]}]}`. Without the guard, that deny would error on every unflagged invoice, and deny it.

The parser rejects a bad policy with every problem listed and its path.

## Quick start

Needs Docker. Running the tests also needs JDK 25.

```sh
git clone https://github.com/taiwoteni/policy-engine.git
cd policy-engine
make up      # builds the app, starts it with Postgres, waits until healthy
make seed    # a demo tenant with users, policies and decisions; prints its API key
make demo    # tampers with the audit log as the database superuser, and catches it
make test    # 59 tests against a real Postgres (Testcontainers)
make bench   # the numbers below
```

The API is at http://localhost:8080, with interactive docs at http://localhost:8080/docs.
- `/admin` requests need an `X-Admin-Key` header (`local-admin-key` by default).
- `/api` requests need the tenant's `X-Api-Key`. An optional `X-Actor` header names who is acting, for the audit log.

```sh
curl -s localhost:8080/api/decisions -H "X-Api-Key: $POLICY_API_KEY" -H 'Content-Type: application/json' \
  -d '{"principal": "ada", "action": "invoice:approve", "resource": "invoice/INV-1"}'
```

```json
{"decision":"allow","reason":"allowed","statement":"approve-under-limit","matchedAllows":["approve-under-limit"],
 "matchedDenies":[],"errors":[],"policyVersion":10,"auditSeq":15,"cached":true}
```

That is `make seed`'s tenant. The seed made the same decision earlier, so this one came from the cache, but it was still written to the audit log as entry 15.

| Endpoint | What it does |
| --- | --- |
| `POST /admin/tenants`, `GET /admin/tenants` | Create a tenant (returns its API key once); list tenants |
| `PUT /api/policies/{id}`, `GET`, `DELETE`; `GET /api/policies` | Store, read and remove policies |
| `PUT /api/roles/{name}`, `/api/users/{id}`, `/api/resources/{type}/{id}` | The directory: roles, users with roles and attributes, resource attributes |
| `POST /api/decisions` | Decide, explain and record. Request attributes can add to the stored ones |
| `POST /api/simulations` | What could this principal do, under the stored policies or a draft set? Not recorded |
| `GET /api/audit/entries`, `/verification` | Read the chain; verify it |
| `GET /api/audit/checkpoints`, `POST`, `GET /api/audit/public-key` | List or sign checkpoints; the key that verifies them |

`make verify` checks every tenant's chain from the command line (`java -jar app.jar verify-audit`). It exits 1 if any chain is broken.

## The number

**100,000 audit entries verified in 136 ms, with every hash recomputed and the signed checkpoint checked. About 1,200 audited decisions per second for one tenant, and 2,400 across four.**

| Measure | Result |
| --- | --- |
| Decision function, in process, 100 statements | 1,108,129 decisions/s on one thread; p50 0.8 µs, p95 1.0 µs, p99 1.3 µs |
| HTTP decisions, 1 tenant, repeated (cache hits) | 1,199/s; p50 21.8, p95 58.7, p99 84.6 ms |
| HTTP decisions, 1 tenant, unique (cache misses) | 1,150/s; p50 23.5, p95 57.0, p99 80.2 ms |
| HTTP decisions, 4 tenants, repeated (cache hits) | 2,373/s; p50 13.0, p95 19.9, p99 24.2 ms |
| HTTP decisions, 4 tenants, unique (cache misses) | 1,959/s; p50 15.9, p95 23.6, p99 28.0 ms |
| Verify 100,000 entries | 136 ms (median of 3) |
| Append 100,000 entries, one transaction per 1,000 | 2,243 appends/s on one tenant |

**How it was measured.**
- The command: `make bench`, which runs [PolicyBenchmarkTest](src/test/java/io/github/taiwoteni/policyengine/bench/PolicyBenchmarkTest.java).
- The machine: an Apple M3 Pro (12 cores, 18 GB). The test JVM ran in a Linux container, with PostgreSQL 18.7 in another.
- The load: 32 client threads, a connection pool of 20, and one JVM for both the app and the client.
- Every HTTP decision goes through the API key filter, is evaluated, and is written to the audit chain before the response.

**What the numbers show.** Caching barely matters, because the audit append is where the time goes.
- The engine decides in about a microsecond.
- A tenant's decisions take turns on its chain head, so throughput grows with the number of tenants, not with cache hits.
- Moving the append into one SQL statement raised the single-tenant throughput from 719 to about 1,200/s ([ADR 0005](docs/decisions/0005-audit-chain-and-signed-checkpoints.md)).

## Threat model

The question is what someone with **write access to the database** can do to the audit log without being noticed. The demo plays that attacker: the database superuser, with triggers disabled.

| The attacker... | Result | Caught by |
| --- | --- | --- |
| Edits an entry: a deny rewritten to an allow | Detected | `hash_mismatch` at that entry |
| Deletes an entry from the middle | Detected | `missing_entry` |
| Cuts entries off the end | Detected | `head_mismatch` against `audit_heads` |
| Cuts entries and rewinds the head, back to before a checkpoint | Detected | `checkpoint_mismatch` |
| Recomputes every hash from the edit on, so the chain links up again | Detected if a checkpoint covers the edit | `checkpoint_mismatch` |
| Inserts a checkpoint signed with their own key | Detected | `untrusted_key` |
| Rewrites or cuts entries **after the newest checkpoint**, recomputing hashes | **Not detected** | The report's `unsignedEntries` says how many entries are exposed this way |
| Deletes the checkpoints as well, then rewrites everything | **Not detected** | Nothing inside the system |
| Holds the signing key as well as the database | **Not detected** | Nothing inside the system |

**What a hash chain can't do on its own.** A hash chain shows the log is consistent with itself. An attacker who can rewrite every row can make a new, consistent log. Checkpoints raise the bar: the rewrite now also needs the signing key, which is kept outside the database. But checkpoints stored in the same database can be deleted along with the entries.

**What would close the gap.** External anchoring: copy each checkpoint somewhere the database's owner can't write. That could be object storage with a retention lock, a transparency log, or simply someone else's inbox. Checkpoints are already logged and listed at `/api/audit/checkpoints` for this. Shipping them out is the top item in Future work.

**Out of scope for this threat model:**
- **SQL injection in the app.** Row-level security is a second wall, not a sandbox. Code running as the app could `RESET ROLE` to the login role. All queries are parameterised, and the tests check that a query without a tenant filter still sees only its own tenant.
- **A compromised app server.** It holds the signing key, and it can lie in its answers.
- **Denial of service.**

The demo (`make demo`) runs in CI on every push. It does the following:
1. Refuses Bola an approval.
2. Checkpoints the chain.
3. Edits the refusal into an allow, and the verifier reports `hash_mismatch` at that entry.
4. Recomputes the chain to hide the edit, and the verifier reports `checkpoint_mismatch`.

## Failure modes and limits

- **Decisions serialise per tenant.** Each one waits its turn on the tenant's audit chain: about 1,200/s for a single tenant on the benchmark machine. Callers that need more should batch.
- **No decision without a record.** If the audit append fails, the request fails. Callers must treat errors as deny.
- **Checkpoints are periodic.** Entries newer than the newest checkpoint (one minute by default) are only as safe as the hash chain.
- **One key per tenant.** The same key manages policies and asks for decisions. The service trusts the principal its caller names.

The full list, with triggers and mitigations: [docs/failure-modes.md](docs/failure-modes.md).

## Decisions

| | Decision |
| --- | --- |
| [0002](docs/decisions/0002-policies-as-json-statements.md) | Policies as JSON statements with a small condition language, parsed into a tree |
| [0003](docs/decisions/0003-deny-overrides-and-failing-closed.md) | Deny overrides, and conditions that fail closed |
| [0004](docs/decisions/0004-tenant-isolation.md) | Tenant isolation in the app and again in Postgres row-level security |
| [0005](docs/decisions/0005-audit-chain-and-signed-checkpoints.md) | A per-tenant SHA-256 chain, appended in one statement, with Ed25519 checkpoints |
| [0006](docs/decisions/0006-cache-keys-carry-the-policy-version.md) | Cache keys carry the tenant's policy version, which decisions read under a share lock |

## Future work

Out of scope on purpose (the project's "won't build" list):

- SSO, OAuth and end-user authentication.
- A policy editing UI.
- Distributed replication.

Natural next steps:

- **External anchoring.** Ship each checkpoint off-box, closing the gap in the threat model.
- **Scoped API keys.** Separate keys for managing policies and for asking for decisions, and key rotation.
- **Group-commit appends.** Batch concurrent decisions into one chain write, to raise per-tenant throughput.
- **A text policy syntax** that compiles to the same tree.

## Licence

[MIT](LICENSE)
