# 0006. Cache keys carry the tenant's policy version

- Status: accepted
- Date: 2026-12-15

## Context

The plan calls for decision caching with explicit invalidation. A decision depends on the tenant's statements, the principal's roles and attributes, the resource's stored attributes, and the request itself. A cache that serves an allow after a deny policy has landed is a security bug. "Usually invalidated" is not good enough.

## Options considered

1. **Version in the key.** Each tenant has a `policy_version`, bumped in the same transaction as any change that can alter a decision. Cache keys include it.
2. **Explicit eviction plus a TTL.** On each change, evict the entries it affects and keep a TTL as a safety net. More precise, but every write path must evict the right entries, and a missed one leaves a stale allow until the TTL runs out.
3. **No cache.** Measure first, and add one only if needed.

## Decision

Option 1.

- Every write in the policy and directory services ends with `bumpPolicyVersion` before it commits: statements, roles, users, role assignments, resource attributes.
- A decision reads the version first, with `FOR SHARE` on the tenant row, and everything else after it. The lock is what makes that order mean something at READ COMMITTED. Without it, a change committing between the version read and the statement read is evaluated, audited and cached under the old version. With it, a change in flight finishes first, and a change that starts later waits for the decision to commit. A test holds a change open and checks that the decision waits for it and then sees all of it. The benchmark shows no measurable cost, because decisions already queue on the tenant's audit head.
- There are two Caffeine caches. Parsed policy sets are keyed by (tenant, version). Whole decisions are keyed by (tenant, version, principal, action, resource, request attributes, context).
- Old entries are never evicted on purpose. They become unreachable when the version moves on, and age out.

## Consequences

Invalidation cannot be forgotten in one write path and remembered in another: there is one call, and the tests check that a new deny takes effect on the very next decision. The trade-off is coarseness. Any change in a tenant invalidates all of that tenant's cached decisions, which is fine for policy data that changes rarely and wasteful if attributes change constantly.

The benchmark also shows the cache is not where the time goes. Cached and uncached decisions run within about 20% of each other (4% apart on one tenant, 21% on four), because the audit append dominates. The engine alone decides in about a microsecond.
