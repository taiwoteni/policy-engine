package io.github.taiwoteni.policyengine.audit;

import io.github.taiwoteni.policyengine.audit.VerificationReport.Kind;
import io.github.taiwoteni.policyengine.audit.VerificationReport.Problem;
import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Walks a tenant's chain from the first entry and reports the first thing wrong. It checks that:
 *
 * <ul>
 *   <li>sequence numbers run 1, 2, 3, ... with no gaps (nothing deleted);
 *   <li>each entry points at the previous entry's hash (nothing replaced or inserted);
 *   <li>each entry's hash matches its contents (nothing edited);
 *   <li>the chain ends exactly at the recorded head (nothing cut off the end);
 *   <li>every checkpoint is signed by a trusted key and matches the entry it pins (nothing rewritten wholesale).
 * </ul>
 *
 * Reads in pages on one snapshot, so it runs alongside live traffic and memory stays flat however long the log is.
 */
@Component
public class AuditVerifier {

    static final int PAGE_SIZE = 5_000;

    private final TenantScope scope;
    private final AuditLog audit;
    private final Checkpoints checkpoints;
    private final SigningKeys keys;

    AuditVerifier(TenantScope scope, AuditLog audit, Checkpoints checkpoints, SigningKeys keys) {
        this.scope = scope;
        this.audit = audit;
        this.checkpoints = checkpoints;
        this.keys = keys;
    }

    public VerificationReport verify(UUID tenant) {
        long started = System.nanoTime();
        return scope.readInTenant(tenant, () -> {
            AuditLog.Head head = audit.head(tenant);
            List<Problem> problems = new ArrayList<>();

            Map<Long, Checkpoints.Checkpoint> signed = new HashMap<>();
            long lastCheckpoint = 0;
            List<Checkpoints.Checkpoint> all = checkpoints.list(tenant);
            for (Checkpoints.Checkpoint checkpoint : all) {
                switch (keys.verify(checkpoint.keyId(), checkpoint.message(), checkpoint.signature())) {
                    case VALID -> {
                        signed.put(checkpoint.seq(), checkpoint);
                        lastCheckpoint = Math.max(lastCheckpoint, checkpoint.seq());
                    }
                    case UNKNOWN_KEY ->
                        problems.add(new Problem(
                                Kind.UNTRUSTED_KEY,
                                checkpoint.seq(),
                                "checkpoint at entry " + checkpoint.seq() + " is signed by key " + checkpoint.keyId()
                                        + ", which is not a trusted key"));
                    case BAD_SIGNATURE ->
                        problems.add(new Problem(
                                Kind.BAD_SIGNATURE,
                                checkpoint.seq(),
                                "checkpoint at entry " + checkpoint.seq() + " has a signature that does not match it"));
                }
            }

            long checked = 0;
            byte[] previous = AuditHash.GENESIS;
            Problem walkProblem = null;
            walk:
            while (true) {
                List<AuditEntry> page = audit.entries(tenant, checked, PAGE_SIZE);
                if (page.isEmpty()) {
                    break;
                }
                for (AuditEntry entry : page) {
                    long expected = checked + 1;
                    walkProblem = check(entry, expected, previous, signed.get(entry.seq()));
                    if (walkProblem != null) {
                        break walk;
                    }
                    previous = entry.entryHash();
                    checked = expected;
                }
            }

            if (walkProblem != null) {
                problems.add(walkProblem);
            } else {
                if (checked != head.seq() || !Arrays.equals(previous, head.hash())) {
                    problems.add(new Problem(
                            Kind.HEAD_MISMATCH,
                            Math.min(checked, head.seq()) + 1,
                            "the chain ends at entry " + checked + " but the recorded head is entry " + head.seq()));
                }
                for (Checkpoints.Checkpoint checkpoint : signed.values()) {
                    if (checkpoint.seq() > checked) {
                        problems.add(new Problem(
                                Kind.CHECKPOINT_MISMATCH,
                                checked + 1,
                                "a signed checkpoint pins entry " + checkpoint.seq() + " but the chain ends at entry "
                                        + checked + ": entries were removed from the end"));
                    }
                }
            }

            Problem first = problems.stream()
                    .min(Comparator.comparingLong(Problem::seq))
                    .orElse(null);
            long unsigned = first == null ? head.seq() - lastCheckpoint : 0;
            return new VerificationReport(
                    tenant,
                    first == null,
                    checked,
                    head.seq(),
                    all.size(),
                    lastCheckpoint,
                    unsigned,
                    first,
                    (System.nanoTime() - started) / 1_000_000);
        });
    }

    private static Problem check(AuditEntry entry, long expected, byte[] previous, Checkpoints.Checkpoint checkpoint) {
        if (entry.seq() != expected) {
            return new Problem(
                    Kind.MISSING_ENTRY,
                    expected,
                    "entry " + expected + " is missing; the next entry is " + entry.seq());
        }
        if (!Arrays.equals(entry.prevHash(), previous)) {
            return new Problem(
                    Kind.BROKEN_LINK,
                    entry.seq(),
                    "entry " + entry.seq() + " does not point at entry " + (entry.seq() - 1) + "'s hash");
        }
        if (!Arrays.equals(entry.recompute(), entry.entryHash())) {
            return new Problem(
                    Kind.HASH_MISMATCH,
                    entry.seq(),
                    "entry " + entry.seq() + "'s contents do not match its hash: it was edited");
        }
        if (checkpoint != null && !Arrays.equals(checkpoint.entryHash(), entry.entryHash())) {
            return new Problem(
                    Kind.CHECKPOINT_MISMATCH,
                    entry.seq(),
                    "entry " + entry.seq() + " no longer matches the checkpoint signed at " + checkpoint.signedAt()
                            + ": the chain up to here was rewritten after it was signed");
        }
        return null;
    }
}
