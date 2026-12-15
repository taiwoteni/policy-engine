# 0002. Policies as JSON statements with a small condition tree

- Status: accepted
- Date: 2026-12-15

## Context

Policies have to be data: stored per tenant, changed at runtime through the API, and evaluated by one function. They must cover role checks and attribute conditions such as "can approve if the amount is under the approver's limit and both are in the same region". A rejected policy should say exactly what is wrong.

## Options considered

1. **JSON statements**, in the style of IAM policies: effect, actions, resources, roles and a `when` condition tree, stored as JSONB and parsed on write.
2. **Relational rows**: role-permission tables plus a conditions table with operator, left and right columns. The database checks references, but nested conditions (`any` inside `all`) turn into recursive rows that are hard to read and harder to diff.
3. **A text language** like Cedar, parsed into an AST. The most readable to write, but a parser, its error messages and its tests would take days that the audit log needs more.

## Decision

Option 1. A statement looks like this:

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

- Operators: `all`, `any`, `not`, `has`, `in`, `eq`, `ne`, `lt`, `lte`, `gt`, `gte`.
- A string starting with `principal.`, `resource.` or `context.` is a reference; any other string is a literal. `{"value": "..."}` writes a literal that would otherwise read as a reference.
- `principal.id`, `resource.type` and `resource.id` are built in. Everything else reads an attribute.
- `PolicyParser` collects every problem with its JSON path before refusing, so one round trip fixes a document.
- Limits per statement: 200 condition nodes and 16 levels of nesting, so one policy cannot slow every decision.
- Patterns use `*` and are matched by a loop rather than a regular expression, so a hostile pattern cannot backtrack catastrophically.

## Consequences

Policies diff cleanly and round-trip through the API unchanged. Each save writes the full document to the audit log, so the log is the policy's history. The price is verbosity: a condition is wordier in JSON than in a purpose-built language, and there is no syntax highlighting. If authors outgrow it, a text syntax can compile to this same tree without touching the engine.
