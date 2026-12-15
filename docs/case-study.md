# Case study

**Problem.** In a multi-tenant product, authorization is where a small mistake becomes a breach. One query without its tenant filter leaks another customer's data. And an access log is only worth as much as it costs to rewrite.

**Approach.** Policies are JSON statements stored per tenant. One pure function evaluates them: deny overrides allow, and the answer names the statement that decided. Tenant isolation is enforced twice. The application filters every query, and Postgres row-level security filters again, for a role that can't bypass it. Every change and every decision is appended, in the same transaction, to a per-tenant hash chain. Ed25519 checkpoints sign each chain's head with a key that isn't stored in the database.

**Hardest trade-off.** Auditing every decision synchronously ([ADR 0005](decisions/0005-audit-chain-and-signed-checkpoints.md)). The engine decides in about a microsecond, but each decision waits its turn on the tenant's chain. Doing the whole append in one SQL statement shortened that wait, from 719 to 1,199 decisions/s per tenant. Asynchronous logging would be faster still, but a decision could then be returned and never recorded.

**Result.** The tamper demo edits a decision as the database superuser, and the verifier names the entry. Recomputing the whole chain to hide the edit is caught by the signed checkpoint. CI runs the demo on every push. Verifying 100,000 entries takes 136 ms.

**What I'd change.** I'd ship checkpoints somewhere the database's owner can't write, then split each tenant's key into admin and decision scopes.
