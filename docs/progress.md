# Progress

One entry per week, newest first. On Monday, write three outcomes. On Friday, mark each one done or not done, with a line on why.

## Week of 2026-12-14

- [x] A decision API that explains itself: deny overrides, the deciding statement named, conditions that fail closed. Done, with 19 engine tests plus API tests.
- [x] Every decision and change in a per-tenant hash chain, plus signed checkpoints, a verifier, and a tamper demo that runs in CI. Done. The demo catches both an edit and a whole-chain rewrite.
- [x] Measured numbers in the README. Done. Moving the append into one SQL statement raised the throughput from 719 to about 1,200 decisions/s per tenant.

Notes: Writing the docs turned up a race. At READ COMMITTED, a policy change committing mid-decision could be evaluated, audited and cached under the old version. It's fixed with `FOR SHARE` on the version read, and a test holds a change open to prove the decision waits.
