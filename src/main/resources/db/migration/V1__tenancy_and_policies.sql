-- Tenants, their directory (roles, users, resources) and their policy statements.
--
-- Tenant isolation is enforced twice. The application filters every query by tenant_id, and Postgres
-- row-level security filters again: tenant-scoped work runs as the policy_app role with app.tenant_id
-- set for the transaction, so a query that forgets its filter still sees only that tenant's rows.

create function app_tenant() returns uuid
    language sql stable
    as $$ select nullif(current_setting('app.tenant_id', true), '')::uuid $$;

-- The role tenant-scoped transactions switch to (SET LOCAL ROLE). It cannot log in, owns nothing and so
-- never bypasses row-level security. The login role that runs the app must be a member.
do $$
begin
    if not exists (select from pg_roles where rolname = 'policy_app') then
        create role policy_app nologin;
    end if;
end
$$;
grant policy_app to current_user;
grant usage on schema public to policy_app;

create table tenants (
    id             uuid primary key default gen_random_uuid(),
    name           text not null unique check (length(name) between 1 and 100),
    -- SHA-256 of the tenant's API key. The key itself is shown once, when the tenant is created.
    api_key_hash   bytea not null unique check (octet_length(api_key_hash) = 32),
    -- Bumped in the same transaction as any change that can alter a decision. Cache keys include it.
    policy_version bigint not null default 1,
    created_at     timestamptz not null default now()
);

create table roles (
    tenant_id   uuid not null references tenants (id),
    name        text not null,
    description text not null default '',
    primary key (tenant_id, name)
);

create table users (
    tenant_id  uuid not null references tenants (id),
    id         text not null,
    attributes jsonb not null default '{}' check (jsonb_typeof(attributes) = 'object'),
    updated_at timestamptz not null default now(),
    primary key (tenant_id, id)
);

-- Both foreign keys include tenant_id, so a user can never hold another tenant's role.
create table user_roles (
    tenant_id uuid not null,
    user_id   text not null,
    role      text not null,
    primary key (tenant_id, user_id, role),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade,
    foreign key (tenant_id, role) references roles (tenant_id, name)
);

create table resources (
    tenant_id  uuid not null references tenants (id),
    type       text not null,
    id         text not null,
    attributes jsonb not null default '{}' check (jsonb_typeof(attributes) = 'object'),
    updated_at timestamptz not null default now(),
    primary key (tenant_id, type, id)
);

create table policies (
    tenant_id  uuid not null references tenants (id),
    id         text not null,
    document   jsonb not null check (jsonb_typeof(document) = 'object'),
    revision   integer not null check (revision > 0),
    updated_at timestamptz not null default now(),
    primary key (tenant_id, id)
);

-- Row-level security. FORCE applies it to the tables' owner too; only superusers skip it.
alter table roles enable row level security;
alter table roles force row level security;
create policy tenant_isolation on roles
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

alter table users enable row level security;
alter table users force row level security;
create policy tenant_isolation on users
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

alter table user_roles enable row level security;
alter table user_roles force row level security;
create policy tenant_isolation on user_roles
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

alter table resources enable row level security;
alter table resources force row level security;
create policy tenant_isolation on resources
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

alter table policies enable row level security;
alter table policies force row level security;
create policy tenant_isolation on policies
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

-- Tenants: policy_app sees only its own row. Not forced, so the login role can look up API keys and
-- create tenants before any tenant is in scope.
alter table tenants enable row level security;
create policy own_tenant on tenants
    using (id = app_tenant());

grant select, update (policy_version) on tenants to policy_app;
grant select, insert, update, delete on roles, users, user_roles, resources, policies to policy_app;
