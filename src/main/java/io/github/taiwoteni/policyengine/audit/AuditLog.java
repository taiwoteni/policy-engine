package io.github.taiwoteni.policyengine.audit;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

/**
 * Appends to a tenant's hash chain. Every append happens in the same transaction as the change or decision it
 * records: if the entry cannot be written, the change rolls back and the decision is never returned. Nothing
 * happens without a record of it.
 */
@Component
public class AuditLog {

    private final JdbcClient jdbc;
    private final JsonMapper json;
    private final Clock clock;

    AuditLog(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
        this.clock = Clock.systemUTC();
    }

    /** Starts an empty chain for a new tenant. Must run inside the tenant's scope. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void start(UUID tenant) {
        jdbc.sql("insert into audit_heads (tenant_id, seq, entry_hash) values (:tenant, 0, :genesis)")
                .param("tenant", tenant)
                .param("genesis", AuditHash.GENESIS)
                .update();
    }

    /**
     * Adds an entry after the tenant's current head. Locking the head row orders appends within a tenant;
     * other tenants' chains are not touched, so they append in parallel. Must run inside the tenant's scope.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public AuditEntry append(UUID tenant, String type, String actor, Object payload) {
        String body = json.writeValueAsString(payload);
        Instant at = AuditHash.truncate(clock.instant());
        // One statement: lock the head, hash the new entry (audit_entry_hash, the SQL twin of AuditHash.entry),
        // insert it and move the head. The lock is then held for this round trip and the commit, nothing more.
        return jdbc.sql("""
                        with head as (
                            select seq + 1 as seq, entry_hash as prev
                            from audit_heads where tenant_id = :tenant
                            for update
                        ), entry as (
                            insert into audit_entries
                                (tenant_id, seq, prev_hash, entry_hash, occurred_at, type, actor, payload)
                            select :tenant, head.seq, head.prev,
                                   audit_entry_hash(:tenant, head.seq, head.prev, :at, :type, :actor, :payload),
                                   :at, :type, :actor, :payload
                            from head
                            returning seq, prev_hash, entry_hash
                        )
                        update audit_heads h set seq = entry.seq, entry_hash = entry.entry_hash
                        from entry where h.tenant_id = :tenant
                        returning entry.seq, entry.prev_hash, entry.entry_hash
                        """)
                .param("tenant", tenant)
                .param("at", OffsetDateTime.ofInstant(at, ZoneOffset.UTC))
                .param("type", type)
                .param("actor", actor)
                .param("payload", body)
                .query((rs, n) -> new AuditEntry(
                        tenant,
                        rs.getLong("seq"),
                        rs.getBytes("prev_hash"),
                        rs.getBytes("entry_hash"),
                        at,
                        type,
                        actor,
                        body))
                .single();
    }

    /** Entries after {@code afterSeq}, oldest first. Must run inside the tenant's scope. */
    public List<AuditEntry> entries(UUID tenant, long afterSeq, int limit) {
        return jdbc.sql("""
                        select tenant_id, seq, prev_hash, entry_hash, occurred_at, type, actor, payload
                        from audit_entries
                        where tenant_id = :tenant and seq > :after
                        order by seq
                        limit :limit
                        """)
                .param("tenant", tenant)
                .param("after", afterSeq)
                .param("limit", limit)
                .query(AuditLog::entry)
                .list();
    }

    /** The tenant's head: the last sequence number and its hash. Must run inside the tenant's scope. */
    Head head(UUID tenant) {
        return jdbc.sql("select seq, entry_hash from audit_heads where tenant_id = :tenant")
                .param("tenant", tenant)
                .query((rs, n) -> new Head(rs.getLong("seq"), rs.getBytes("entry_hash")))
                .single();
    }

    record Head(long seq, byte[] hash) {}

    static AuditEntry entry(ResultSet rs, int row) throws SQLException {
        return new AuditEntry(
                rs.getObject("tenant_id", UUID.class),
                rs.getLong("seq"),
                rs.getBytes("prev_hash"),
                rs.getBytes("entry_hash"),
                rs.getObject("occurred_at", OffsetDateTime.class).toInstant(),
                rs.getString("type"),
                rs.getString("actor"),
                rs.getString("payload"));
    }
}
