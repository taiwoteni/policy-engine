# 0005. Per-tenant hash chains with Ed25519-signed checkpoints

- Status: accepted
- Date: 2026-12-15

## Context

Every policy change and every decision is written to an audit log. The log has to show if anyone changes it later, including someone with full write access to the database. That someone could be a compromised admin account, a leaked superuser password, or an insider.

## Options considered

1. **A plain hash chain** per tenant: each entry stores the previous entry's hash. Editing or deleting one entry breaks the chain. Recomputing every hash after the edit does not.
2. **One global chain**: simplest to verify, but every append in the system queues on one row.
3. **An HMAC chain** keyed by a secret outside the database: a database-only attacker cannot recompute it, but nobody without the secret can verify it either.
4. **A per-tenant chain plus signed checkpoints**: periodically sign each chain's head with an Ed25519 key that is not in the database.

## Decision

Option 4.

**The chain.**
- Entry *n* stores `prev_hash` (entry *n−1*'s hash) and `entry_hash = SHA-256(encoding)`. The encoding has a domain tag, then tenant, seq, prev hash, time in microseconds, type, actor and payload. Each field is a 4-byte length plus its UTF-8 bytes, so no two different entries can encode the same way.
- The payload is stored as the exact JSON text that was hashed, not as `jsonb`, so verification never depends on how Postgres normalises JSON.
- One chain per tenant: appends lock that tenant's head row, and different tenants append in parallel.

**Appending.**
- An append is one SQL statement: lock the head, hash with `audit_entry_hash()`, insert, move the head. The lock is then held for one round trip and the commit.
- The verifier recomputes every hash in Java (`AuditHash`). Two independent implementations must agree on every entry, and a test checks that they do, including on multi-byte UTF-8.
- The tables reject `UPDATE`, `DELETE` and `TRUNCATE` with triggers, and `policy_app` has no grant for them.
- An append happens in the same transaction as the change or decision it records. If it fails, the change rolls back and the decision is never returned.

**Checkpoints.**
- Each minute, each tenant whose chain grew gets a checkpoint: (tenant, seq, entry hash, time), signed with Ed25519.
- The private key comes from configuration or from a file on a separate volume, never from the database.
- The public keys the verifier trusts also come from configuration. Otherwise an attacker could add their own key and re-sign.

**The verifier** (`GET /api/audit/verification`, or `verify-audit` for every tenant) reports the first problem it finds:
- `missing_entry`: a sequence number is missing.
- `broken_link`: an entry does not point at the previous entry's hash.
- `hash_mismatch`: an entry's contents do not match its hash.
- `head_mismatch`: the chain ends before the recorded head.
- `checkpoint_mismatch`: a signed checkpoint disagrees with the chain, or pins an entry beyond its end.
- `bad_signature`: a checkpoint's signature is invalid.
- `untrusted_key`: a checkpoint is signed by a key that is not trusted.

## Consequences

What it catches, from someone with database write access: any edit, deletion, insertion or reordering, and any rewrite that recomputes the chain, back to the last checkpoint. `scripts/tamper-demo.sh` shows the first and the last of these, and CI runs it.

What it does not catch, stated in tests:
- Rewriting or cutting entries after the newest checkpoint, with the head moved to match. Checkpoint frequency bounds this window, and `unsignedEntries` in each report says how many entries sit in it.
- Deleting checkpoints along with the entries they pin. The triggers stop this unless the attacker is a superuser.
- An attacker who has both the database and the signing key.

Closing these needs the checkpoints to exist somewhere the database's owner cannot write. That means external anchoring, for example object storage with a retention lock, or publishing chain heads. Checkpoints are logged, and listed at `/api/audit/checkpoints`, so they can be shipped out; doing that is future work. Per-tenant appends serialise: about 1,200 audited decisions per second for one tenant on the benchmark machine, rising with more tenants.
