package io.github.taiwoteni.policyengine.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.taiwoteni.policyengine.IntegrationTest;
import io.github.taiwoteni.policyengine.audit.VerificationReport.Kind;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The audit log against an attacker who can write to the database directly. {@link #asAttacker} runs SQL as
 * the superuser with triggers switched off, which is more access than the application ever has.
 */
class AuditLogTest extends IntegrationTest {

    @Autowired
    AuditVerifier verifier;

    @Autowired
    Checkpoints checkpoints;

    @Autowired
    VerifyAuditCommand command;

    @Autowired
    PlatformTransactionManager transactions;

    /** Five entries: tenant.created, role.put, user.put, resource.put, policy.put. */
    private Tenant tenantWithFiveEntries() {
        Tenant tenant = createTenant();
        approvalExample(tenant);
        return tenant;
    }

    private void asAttacker(String sql, Object... params) {
        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            jdbc.sql("set local session_replication_role = replica").update();
            var statement = jdbc.sql(sql);
            for (int i = 0; i < params.length; i++) {
                statement = statement.param(i + 1, params[i]);
            }
            statement.update();
        });
    }

    @Test
    void recordsEveryChangeAndDecisionInOrder() {
        Tenant tenant = tenantWithFiveEntries();
        decide(tenant, "ada", "invoice:approve", "invoice/INV-1");

        assertThat(read(get(tenant, "/api/audit/entries"), "$[*].type").toString())
                .isEqualTo("[\"tenant.created\",\"role.put\",\"user.put\",\"resource.put\",\"policy.put\","
                        + "\"decision\"]");
        assertThat(read(get(tenant, "/api/audit/entries?after=4"), "$[0].payload.document.effect")
                        .toString())
                .isEqualTo("allow");
        VerificationReport report = verifier.verify(tenant.id());
        assertThat(report.intact()).isTrue();
        assertThat(report.entriesChecked()).isEqualTo(6);
        assertThat(report.unsignedEntries()).isEqualTo(6);
    }

    @Test
    void theLogIsAppendOnlyEvenForTheDatabaseOwner() {
        Tenant tenant = tenantWithFiveEntries();

        assertThatThrownBy(() -> jdbc.sql("update audit_entries set actor = 'x' where tenant_id = :t")
                        .param("t", tenant.id())
                        .update())
                .rootCause()
                .hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.sql("delete from audit_entries where tenant_id = :t")
                        .param("t", tenant.id())
                        .update())
                .rootCause()
                .hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.sql("truncate audit_entries cascade").update())
                .rootCause()
                .hasMessageContaining("append-only");
    }

    @Test
    void anEditedEntryBreaksTheChainAtThatEntry() {
        Tenant tenant = tenantWithFiveEntries();

        asAttacker(
                "update audit_entries set payload = replace(payload, '5000', '50000000') where tenant_id = ? and seq = 3",
                tenant.id());

        VerificationReport report = verifier.verify(tenant.id());
        assertThat(report.intact()).isFalse();
        assertThat(report.problem().kind()).isEqualTo(Kind.HASH_MISMATCH);
        assertThat(report.problem().seq()).isEqualTo(3);
    }

    @Test
    void aDeletedEntryLeavesAGap() {
        Tenant tenant = tenantWithFiveEntries();

        asAttacker("delete from audit_entries where tenant_id = ? and seq = 2", tenant.id());

        VerificationReport report = verifier.verify(tenant.id());
        assertThat(report.problem().kind()).isEqualTo(Kind.MISSING_ENTRY);
        assertThat(report.problem().seq()).isEqualTo(2);
    }

    @Test
    void entriesCutFromTheEndDisagreeWithTheHead() {
        Tenant tenant = tenantWithFiveEntries();

        asAttacker("delete from audit_entries where tenant_id = ? and seq > 3", tenant.id());

        VerificationReport report = verifier.verify(tenant.id());
        assertThat(report.problem().kind()).isEqualTo(Kind.HEAD_MISMATCH);
        assertThat(report.problem().seq()).isEqualTo(4);
    }

    @Test
    void aCheckpointCatchesATruncationThatAlsoRewindsTheHead() {
        Tenant tenant = tenantWithFiveEntries();
        assertThat(checkpoints.checkpoint(tenant.id())).isPresent();

        truncateTo(tenant.id(), 3);

        VerificationReport report = verifier.verify(tenant.id());
        assertThat(report.problem().kind()).isEqualTo(Kind.CHECKPOINT_MISMATCH);
        assertThat(report.problem().detail()).contains("pins entry 5 but the chain ends at entry 3");
    }

    @Test
    void aCheckpointCatchesAWholesaleRewrite() {
        Tenant tenant = tenantWithFiveEntries();
        checkpoints.checkpoint(tenant.id());

        rewriteFrom(tenant.id(), 3);

        VerificationReport report = verifier.verify(tenant.id());
        assertThat(report.problem().kind()).isEqualTo(Kind.CHECKPOINT_MISMATCH);
        assertThat(report.problem().seq()).isEqualTo(5);
    }

    /**
     * The limits, stated as tests: without a checkpoint covering them, a rewrite that recomputes every hash, or a
     * truncation that also rewinds the head, leaves a chain that verifies. The report says how many entries are in
     * that position, and the README's threat model says what closes the gap.
     */
    @Test
    void withoutACheckpointARewriteOrACleanTruncationGoesUnnoticed() {
        Tenant rewritten = tenantWithFiveEntries();
        rewriteFrom(rewritten.id(), 3);
        VerificationReport afterRewrite = verifier.verify(rewritten.id());
        assertThat(afterRewrite.intact()).isTrue();
        assertThat(afterRewrite.unsignedEntries()).isEqualTo(5);

        Tenant truncated = tenantWithFiveEntries();
        checkpoints.checkpoint(truncated.id());
        decide(truncated, "ada", "invoice:approve", "invoice/INV-1");
        truncateTo(truncated.id(), 5);
        assertThat(verifier.verify(truncated.id()).intact()).isTrue();
    }

    @Test
    void aCheckpointSignedWithAnotherKeyIsNotTrusted() {
        Tenant tenant = tenantWithFiveEntries();
        SigningKeys forger = new SigningKeys("", "", List.of());
        byte[] head = jdbc.sql("select entry_hash from audit_heads where tenant_id = :t")
                .param("t", tenant.id())
                .query(byte[].class)
                .single();
        java.time.Instant at = AuditHash.truncate(java.time.Instant.now());

        asAttacker(
                "insert into audit_checkpoints (tenant_id, seq, entry_hash, signed_at, key_id, signature)"
                        + " values (?, 5, ?, ?, ?, ?)",
                tenant.id(),
                head,
                OffsetDateTime.ofInstant(at, ZoneOffset.UTC),
                forger.keyId(),
                forger.sign(AuditHash.checkpointMessage(tenant.id(), 5, head, at)));

        assertThat(verifier.verify(tenant.id()).problem().kind()).isEqualTo(Kind.UNTRUSTED_KEY);
    }

    @Test
    void theDatabaseAndJavaHashEntriesIdentically() {
        // Appends hash in SQL; the verifier hashes in Java. Multi-byte UTF-8 is where a length counted in
        // characters instead of bytes would make them disagree.
        UUID tenant = UUID.randomUUID();
        java.time.Instant at = AuditHash.truncate(java.time.Instant.now());
        String actor = "Adéọlá·ops";
        String payload = "{\"note\":\"₦4,000 — approved ✓\"}";
        byte[] previous = AuditHash.entry(tenant, 1, AuditHash.GENESIS, at, "x", "y", "{}");

        byte[] fromSql = jdbc.sql("select audit_entry_hash(:t, 2, :prev, :at, 'decision', :actor, :payload)")
                .param("t", tenant)
                .param("prev", previous)
                .param("at", OffsetDateTime.ofInstant(at, ZoneOffset.UTC))
                .param("actor", actor)
                .param("payload", payload)
                .query(byte[].class)
                .single();

        assertThat(fromSql).isEqualTo(AuditHash.entry(tenant, 2, previous, at, "decision", actor, payload));
    }

    @Test
    void concurrentDecisionsKeepTheChainContiguous() throws Exception {
        Tenant tenant = tenantWithFiveEntries();
        int threads = 16;
        int each = 25;

        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            List<Future<?>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                futures.add(pool.submit(() -> {
                    for (int i = 0; i < each; i++) {
                        assertThat(decide(tenant, "ada", "invoice:approve", "invoice/INV-1"))
                                .hasStatus(HttpStatus.OK);
                    }
                }));
            }
            for (Future<?> future : futures) {
                future.get();
            }
        }

        VerificationReport report = verifier.verify(tenant.id());
        assertThat(report.intact()).isTrue();
        assertThat(report.headSeq()).isEqualTo(5 + threads * each);
    }

    @Test
    void theVerifyCommandExitsNonZeroWhenAChainIsBroken() {
        Tenant tenant = tenantWithFiveEntries();
        String[] args = {"verify-audit", "--tenant=" + tenant.id()};

        command.run(new DefaultApplicationArguments(args));
        assertThat(command.getExitCode()).isZero();

        asAttacker("delete from audit_entries where tenant_id = ? and seq = 4", tenant.id());
        command.run(new DefaultApplicationArguments(args));
        assertThat(command.getExitCode()).isEqualTo(1);
    }

    /** Deletes everything after {@code seq} and points the head at {@code seq}, as a careful attacker would. */
    private void truncateTo(UUID tenant, long seq) {
        asAttacker("delete from audit_entries where tenant_id = ? and seq > ?", tenant, seq);
        asAttacker(
                "update audit_heads set seq = ?, entry_hash = (select entry_hash from audit_entries"
                        + " where tenant_id = ? and seq = ?) where tenant_id = ?",
                seq,
                tenant,
                seq,
                tenant);
    }

    /**
     * Edits entry {@code from} and recomputes every hash after it, then moves the head: the strongest attack on a
     * bare hash chain. Uses the public hash format, as anyone could.
     */
    private void rewriteFrom(UUID tenant, long from) {
        List<AuditEntry> entries =
                jdbc.sql("""
                        select tenant_id, seq, prev_hash, entry_hash, occurred_at, type, actor, payload
                        from audit_entries where tenant_id = :t order by seq
                        """).param("t", tenant).query(AuditLog::entry).list();
        byte[] previous = AuditHash.GENESIS;
        for (AuditEntry e : entries) {
            if (e.seq() < from) {
                previous = e.entryHash();
                continue;
            }
            String payload = e.seq() == from ? e.payload().replace("5000", "50000000") : e.payload();
            byte[] hash = AuditHash.entry(tenant, e.seq(), previous, e.occurredAt(), e.type(), e.actor(), payload);
            asAttacker(
                    "update audit_entries set payload = ?, prev_hash = ?, entry_hash = ? where tenant_id = ? and seq = ?",
                    payload,
                    previous,
                    hash,
                    tenant,
                    e.seq());
            previous = hash;
        }
        asAttacker("update audit_heads set entry_hash = ? where tenant_id = ?", previous, tenant);
    }
}
