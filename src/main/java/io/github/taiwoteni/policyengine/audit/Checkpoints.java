package io.github.taiwoteni.policyengine.audit;

import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import io.github.taiwoteni.policyengine.tenancy.TenantService;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Signs each tenant's chain head with the Ed25519 key. A checkpoint pins every entry up to its sequence
 * number: rewriting any of them, even recomputing every hash after the edit, no longer matches the signature.
 * Entries after the newest checkpoint are protected by the chain alone until the next one.
 */
@Component
public class Checkpoints {

    private static final Logger log = LoggerFactory.getLogger(Checkpoints.class);

    public record Checkpoint(
            UUID tenant, long seq, byte[] entryHash, Instant signedAt, String keyId, byte[] signature) {

        // Arrays are mutable; copy them in and out so a checkpoint can't change after it is made.
        public Checkpoint {
            entryHash = entryHash.clone();
            signature = signature.clone();
        }

        @Override
        public byte[] entryHash() {
            return entryHash.clone();
        }

        @Override
        public byte[] signature() {
            return signature.clone();
        }

        byte[] message() {
            return AuditHash.checkpointMessage(tenant, seq, entryHash, signedAt);
        }
    }

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final TenantService tenants;
    private final AuditLog audit;
    private final SigningKeys keys;
    private final Clock clock = Clock.systemUTC();

    Checkpoints(JdbcClient jdbc, TenantScope scope, TenantService tenants, AuditLog audit, SigningKeys keys) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.tenants = tenants;
        this.audit = audit;
        this.keys = keys;
    }

    /** Checkpoints every tenant whose chain has grown since its last checkpoint. */
    @Scheduled(fixedDelayString = "${audit.checkpoint-interval}", initialDelayString = "${audit.checkpoint-interval}")
    public void checkpointAll() {
        for (UUID tenant : tenants.ids()) {
            try {
                checkpoint(tenant)
                        .ifPresent(c -> log.info(
                                "Checkpoint tenant={} seq={} hash={} key={} signature={}",
                                c.tenant(),
                                c.seq(),
                                AuditHash.hex(c.entryHash()),
                                c.keyId(),
                                java.util.Base64.getEncoder().encodeToString(c.signature())));
            } catch (RuntimeException e) {
                log.error("Could not checkpoint tenant {}", tenant, e);
            }
        }
    }

    /** Signs the tenant's current head, unless it is already checkpointed. */
    public Optional<Checkpoint> checkpoint(UUID tenant) {
        return scope.inTenant(tenant, () -> {
            AuditLog.Head head = audit.head(tenant);
            long last = jdbc.sql("select coalesce(max(seq), 0) from audit_checkpoints where tenant_id = :tenant")
                    .param("tenant", tenant)
                    .query(Long.class)
                    .single();
            if (head.seq() == 0 || head.seq() <= last) {
                return Optional.<Checkpoint>empty();
            }
            Instant signedAt = AuditHash.truncate(clock.instant());
            byte[] message = AuditHash.checkpointMessage(tenant, head.seq(), head.hash(), signedAt);
            Checkpoint checkpoint =
                    new Checkpoint(tenant, head.seq(), head.hash(), signedAt, keys.keyId(), keys.sign(message));
            int inserted = jdbc.sql("""
                            insert into audit_checkpoints (tenant_id, seq, entry_hash, signed_at, key_id, signature)
                            values (:tenant, :seq, :hash, :signedAt, :keyId, :signature)
                            on conflict do nothing
                            """)
                    .param("tenant", tenant)
                    .param("seq", checkpoint.seq())
                    .param("hash", checkpoint.entryHash())
                    .param("signedAt", OffsetDateTime.ofInstant(signedAt, ZoneOffset.UTC))
                    .param("keyId", checkpoint.keyId())
                    .param("signature", checkpoint.signature())
                    .update();
            // Another instance may have signed the same head a moment earlier; theirs is just as good.
            return inserted == 1 ? Optional.of(checkpoint) : Optional.<Checkpoint>empty();
        });
    }

    /** All of a tenant's checkpoints, oldest first. Must run inside the tenant's scope. */
    public List<Checkpoint> list(UUID tenant) {
        return jdbc.sql("""
                        select tenant_id, seq, entry_hash, signed_at, key_id, signature
                        from audit_checkpoints where tenant_id = :tenant order by seq
                        """)
                .param("tenant", tenant)
                .query((rs, n) -> new Checkpoint(
                        rs.getObject("tenant_id", UUID.class),
                        rs.getLong("seq"),
                        rs.getBytes("entry_hash"),
                        rs.getObject("signed_at", OffsetDateTime.class).toInstant(),
                        rs.getString("key_id"),
                        rs.getBytes("signature")))
                .list();
    }
}
