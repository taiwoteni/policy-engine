# Failure modes and limits

| Failure | Trigger | Effect | How it shows up | Mitigation |
| --- | --- | --- | --- | --- |
| Database unavailable | Container stopped, network partition | No decisions, no changes | Readiness probe goes `DOWN`; the API returns 5xx | Callers must treat an error as a deny. Nothing is half-written: one transaction per request |
| Audit append fails | Disk full, lock timeout | That request fails and returns no decision | 5xx on `/api/decisions` | By design: no decision without a record of it |
| One tenant saturates its chain | Over about 1,200 audited decisions/s for one tenant (benchmark machine) | Requests queue on that tenant's head lock; p95 rises | Latency on that tenant only; other tenants are unaffected | Batch in the caller. Future work: group-commit appends |
| A deny's condition errors | A policy reads an attribute some principals lack | Those requests are denied with `deny_errored` | The decision names the statement and the error | Use `has` to guard optional attributes; fix the data or the policy |
| A change and a decision overlap | A policy or directory write commits while a decision runs | The later one waits for the earlier one to commit | Slightly higher latency during writes | By design ([ADR 0006](decisions/0006-cache-keys-carry-the-policy-version.md)): a decision never mixes two versions |
| Signing key lost | Volume deleted, key not backed up | Old checkpoints can't be verified unless the public key was kept | `untrusted_key` from the verifier after a restart with a new key | Back up the key; list retired public keys in `AUDIT_TRUSTED_PUBLIC_KEYS` |
| Signing key leaked | Stolen along with database access | A full rewrite can be re-signed | Nothing, from inside the system | Keep the key off the database host. External anchoring (future work) |
| Audit tampered with by a database superuser | Direct SQL with triggers disabled | Depends on what changed; see the README's threat model | The verifier's first problem and the entry number | See the threat model |

## Known limits

Measured on the benchmark machine (Apple M3 Pro, 12 cores, PostgreSQL in Docker):

- **Throughput.** The audit append serialises decisions per tenant.
  - About 1,200 audited decisions/s for one tenant, and 2,400/s spread over four.
  - The decision function alone runs at over a million decisions per second on one thread.
- **Verification** reads the whole chain. 100,000 entries take about 140 ms. It runs on a snapshot, alongside live traffic.
- **Input sizes.**
  - Attributes: at most 16 KB per user, per resource, and per request.
  - Conditions: at most 200 nodes and 16 levels deep per statement.
- **Cache invalidation** is per tenant. Any change invalidates all of that tenant's cached decisions.

## Not handled

- **End-user authentication.** The service trusts the principal its caller names. A tenant's API key authenticates the calling service, not the person.
- **Scoped keys.** One key per tenant can both change policies and ask for decisions.
- **Rate limiting.** Put the service behind a gateway that does it.
- **External anchoring of checkpoints.** Designed for, not built. See the README's threat model.
