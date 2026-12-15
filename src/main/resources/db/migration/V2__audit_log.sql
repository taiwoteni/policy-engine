-- The tamper-evident audit log: one hash chain per tenant, plus signed checkpoints of each chain's head.
--
-- Each entry stores the hash of the previous one, so editing or deleting an entry breaks the chain.
-- A hash chain alone cannot stop someone who rewrites every entry from the edit onwards; the Ed25519
-- checkpoints can, because the signing key is not in the database. See docs/decisions/0005.

create table audit_entries (
    tenant_id   uuid not null references tenants (id),
    seq         bigint not null check (seq > 0),
    prev_hash   bytea not null check (octet_length(prev_hash) = 32),
    entry_hash  bytea not null check (octet_length(entry_hash) = 32),
    occurred_at timestamptz not null,
    type        text not null,
    actor       text not null,
    -- The exact JSON text that was hashed. Kept as text, not jsonb, so verification never depends on
    -- how the database normalises JSON.
    payload     text not null,
    primary key (tenant_id, seq)
);

-- The latest entry of each chain. Appends lock this row, which orders them within a tenant while
-- different tenants append in parallel.
create table audit_heads (
    tenant_id  uuid primary key references tenants (id),
    seq        bigint not null check (seq >= 0),
    entry_hash bytea not null check (octet_length(entry_hash) = 32)
);

create table audit_checkpoints (
    tenant_id  uuid not null references tenants (id),
    seq        bigint not null check (seq > 0),
    entry_hash bytea not null check (octet_length(entry_hash) = 32),
    signed_at  timestamptz not null,
    key_id     text not null,
    signature  bytea not null,
    primary key (tenant_id, seq)
);

-- The entry hash, in SQL, so an append is one statement: lock the head, hash, insert, move the head. That keeps
-- the per-tenant lock held for one round trip plus the commit. The same encoding is implemented in Java
-- (AuditHash), which the verifier uses: two independent implementations that must agree on every entry.
-- Each field is a 4-byte big-endian length and its UTF-8 bytes.
create function audit_field(value text) returns bytea
    language sql immutable strict
    as $$ select int4send(octet_length(convert_to(value, 'UTF8'))) || convert_to(value, 'UTF8') $$;

create function audit_entry_hash(
    p_tenant uuid, p_seq bigint, p_prev bytea, p_occurred_at timestamptz, p_type text, p_actor text, p_payload text)
    returns bytea
    language sql immutable strict
    as $$
        select sha256(
               audit_field('policy-engine/audit-entry/v1')
            || audit_field(p_tenant::text)
            || audit_field(p_seq::text)
            || audit_field(encode(p_prev, 'hex'))
            || audit_field(((extract(epoch from p_occurred_at) * 1000000)::bigint)::text)
            || audit_field(p_type)
            || audit_field(p_actor)
            || audit_field(p_payload))
    $$;

-- Append-only: no updates, deletes or truncation, whoever asks. Getting past this needs a superuser or
-- the tables' owner, which is exactly the attacker the hash chain and the checkpoints are for.
create function reject_audit_change() returns trigger
    language plpgsql
    as $$
begin
    raise exception 'audit tables are append-only (% on %)', tg_op, tg_table_name
        using errcode = 'insufficient_privilege';
end
$$;

create trigger audit_entries_append_only
    before update or delete on audit_entries
    for each row execute function reject_audit_change();
create trigger audit_entries_no_truncate
    before truncate on audit_entries
    for each statement execute function reject_audit_change();
create trigger audit_checkpoints_append_only
    before update or delete on audit_checkpoints
    for each row execute function reject_audit_change();
create trigger audit_checkpoints_no_truncate
    before truncate on audit_checkpoints
    for each statement execute function reject_audit_change();

alter table audit_entries enable row level security;
alter table audit_entries force row level security;
create policy tenant_isolation on audit_entries
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

alter table audit_heads enable row level security;
alter table audit_heads force row level security;
create policy tenant_isolation on audit_heads
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

alter table audit_checkpoints enable row level security;
alter table audit_checkpoints force row level security;
create policy tenant_isolation on audit_checkpoints
    using (tenant_id = app_tenant()) with check (tenant_id = app_tenant());

grant select, insert on audit_entries, audit_checkpoints to policy_app;
grant select, insert, update on audit_heads to policy_app;
