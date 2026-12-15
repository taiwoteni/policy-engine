# 0003. Deny overrides, and conditions that can't be evaluated fail closed

- Status: accepted
- Date: 2026-12-15

## Context

Several statements can match one request, and some will disagree. The engine needs one rule for combining them that a policy author can predict. It also needs a rule for conditions that cannot be evaluated, because attributes go missing: a user without a `region`, a request without a `riskScore`.

## Options considered

1. **Deny overrides, default deny.** Any matching deny wins. Otherwise any matching allow wins. Otherwise deny. Order never matters.
2. **First match wins**, by priority. Easy to trace, like a firewall, but inserting a statement in the wrong place silently changes outcomes elsewhere.
3. **Allow overrides.** Fine for feature flags, too permissive for access control.

For conditions that cannot be evaluated, there were three choices: treat them as false, treat them as an error that skips the statement, or skip the statement but deny if it was a deny.

## Decision

Option 1, with three-valued conditions. A condition is true, false, or an error. A missing attribute or a type mismatch (`lt` on a string) is an error, not false, so `{"not": {"eq": ["principal.suspended", true]}}` cannot grant access to a user whose `suspended` flag is missing. When a statement errors:

- an **allow** simply does not apply;
- a **deny** denies the request, with reason `deny_errored`. If we cannot tell whether a prohibition applies, we assume it does.

`has` is provided so authors can branch on a missing attribute on purpose. Statements are evaluated in id order, so the statement a decision names is deterministic. Every decision reports the deciding statement, all matching allows and denies, and every statement that errored.

## Consequences

Adding a statement can only take access away (a deny) or add it where nothing denied it (an allow), never reorder anything else. A typo in a deny's attribute name shows up as `deny_errored` decisions rather than as quietly granted access. The cost: an erroring deny can block legitimate requests until the policy or the data is fixed. The decision response lists the error, so this is visible immediately.
