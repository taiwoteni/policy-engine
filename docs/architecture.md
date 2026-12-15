# Architecture

## Context

```mermaid
flowchart LR
    op([Operator]) -->|X-Admin-Key: create tenants| svc
    pep([Tenant's own services]) -->|X-Api-Key: decisions,<br/>policies, directory| svc[policy-engine]
    svc --> db[(PostgreSQL 18<br/>row-level security)]
    key[/Ed25519 signing key<br/>own volume/] --- svc
    svc -.->|checkpoints: logs and<br/>GET /api/audit/checkpoints| ext[(Store the database owner<br/>can't write: future work)]
```

The system is one Spring Boot service and one PostgreSQL database. A tenant's services ask it "may this principal do this to that resource?" and act on the answer. The service never enforces anything itself. It decides, explains the decision, and records it.

## Code layout

The code is packaged by feature. The engine (the `policy` model and parser, and `decision.PolicyEngine`) imports nothing from Spring.

| Package | Responsibility |
| --- | --- |
| `policy` | The statement model (`Statement`, `Condition`, `Operand`), `PolicyParser`, glob matching, and `PolicyService`, which stores statements |
| `decision` | `PolicyEngine.decide`, the one decision function; `DecisionService`, which adds caching, auditing and simulation |
| `directory` | Roles; users with their roles and attributes; resources with their attributes |
| `tenancy` | Tenants and their API keys; `TenantScope`, which runs work as `policy_app` with the tenant set for row-level security |
| `audit` | `AuditLog` (append), `AuditHash` (the encoding), `Checkpoints` (Ed25519), `AuditVerifier`, and the `verify-audit` command |
| `api` | The API key filter, the caller's identity, and problem-detail errors |

## Main flow: one decision

```mermaid
sequenceDiagram
    participant P as Tenant service
    participant F as ApiKeyFilter
    participant D as DecisionService
    participant E as PolicyEngine
    participant DB as PostgreSQL
    P->>F: POST /api/decisions (X-Api-Key)
    F->>DB: tenant for SHA-256(key)
    F->>D: Caller(tenant, actor)
    D->>DB: BEGIN; SET LOCAL role policy_app, app.tenant_id
    D->>DB: SELECT policy_version ... FOR SHARE
    alt decision cached for (tenant, version, request)
        D->>D: reuse it
    else
        D->>DB: statements (cached per version), principal, resource
        D->>E: decide(policySet, input)
        E-->>D: allow or deny, deciding statement, matches, errors
    end
    D->>DB: one statement: lock head, hash, insert entry, move head
    D->>DB: COMMIT
    D-->>P: decision, reason, statement, policyVersion, auditSeq
```

If the audit append fails, the transaction rolls back and the caller gets an error, not a decision. The `FOR SHARE` on the tenant row keeps the version and everything read after it consistent, at no measurable cost ([ADR 0006](decisions/0006-cache-keys-carry-the-policy-version.md)).

## Data model

| Table | Invariant |
| --- | --- |
| `tenants` | One API key hash per tenant. `policy_version` moves forward with every change that can alter a decision |
| `roles`, `users`, `user_roles`, `resources`, `policies` | Each row belongs to one tenant, enforced by row-level security. References between them include `tenant_id` |
| `audit_entries` | Per tenant, `seq` runs 1, 2, 3, and so on. Each `prev_hash` equals the previous `entry_hash`. No row is ever updated or deleted |
| `audit_heads` | The latest `(seq, entry_hash)` of each chain. Appends lock this row |
| `audit_checkpoints` | An Ed25519 signature over `(tenant, seq, entry_hash, signed_at)`. Append-only |

## Where state lives

- **Everything that matters** is in PostgreSQL. Each request writes it in one transaction.
- **Caches** of parsed policy sets and decisions are in process memory and safe to lose. They rebuild on the next request.
- **The signing key** is in configuration, or in a file on its own volume.
  - Losing it doesn't damage the log. Checkpoints it signed stay verifiable as long as its public key is kept in `AUDIT_TRUSTED_PUBLIC_KEYS`.
  - Leaking it removes the protection checkpoints give against a rewrite.
