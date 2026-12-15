# 0004. Tenant isolation: row-level security plus an application filter

- Status: accepted
- Date: 2026-12-15

## Context

Every tenant's users, roles, resources, policies and audit log share tables. One missing `where tenant_id = ?` in one query would leak another tenant's data or let its policies decide for someone else. Tests catch most of these mistakes, but not all, and the mistake they miss is the one that matters.

## Options considered

1. **Application filter only**: every query takes the tenant. Simple and portable, but one forgotten clause is a leak.
2. **Row-level security plus the application filter**: Postgres adds the tenant condition itself, so a forgotten clause returns nothing rather than everything.
3. **Schema per tenant**: strong separation, but migrations run once per tenant and the audit verifier and checkpoint job would have to loop over schemas.

## Decision

Option 2.

- A tenant's API key identifies the tenant. The tenant is never taken from the URL or the body.
- Tenant work runs through `TenantScope`, which opens a transaction and sets two values for it: `role` becomes `policy_app` and `app.tenant_id` becomes the tenant.
- `policy_app` cannot log in, owns no tables and is not a superuser, so row-level security always applies to it.
- Every tenant table has a policy: `using (tenant_id = app_tenant()) with check (tenant_id = app_tenant())`. Tables use `FORCE ROW LEVEL SECURITY`, so their owner is filtered too.
- `app_tenant()` returns null when no tenant is set, and null matches no rows: fail closed.
- Both settings are transaction-local, so a pooled connection never carries a tenant into the next request.
- Foreign keys between tenant tables include `tenant_id`, so a user can never hold another tenant's role, even through raw SQL.
- `policy_app` has no `UPDATE` or `DELETE` on the audit tables.

Each layer is tested on its own. One test calls the API with one tenant's key against another tenant's data. Another runs a deliberately unfiltered query inside a tenant scope and gets only that tenant's rows. A third inserts a row for another tenant and is refused by Postgres.

## Consequences

A bug in a query now fails closed instead of leaking. Each tenant transaction costs one extra statement to set the role and tenant. Superusers still bypass row-level security, as does the login role when it runs outside `TenantScope`. That path is kept to tenant creation and API-key lookup.

Row-level security defends against application bugs, not against SQL injection. Injected SQL runs on the same connection, and could `RESET ROLE` if the login role is a member of `policy_app`. Parameterised queries everywhere are what stop injection. In production the login role should also not be a superuser.
