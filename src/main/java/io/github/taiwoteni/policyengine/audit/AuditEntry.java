package io.github.taiwoteni.policyengine.audit;

import java.time.Instant;
import java.util.UUID;

/** One link in a tenant's chain, as stored. */
public record AuditEntry(
        UUID tenant,
        long seq,
        byte[] prevHash,
        byte[] entryHash,
        Instant occurredAt,
        String type,
        String actor,
        String payload) {

    // Arrays are mutable; copy them in and out so an entry can't change after it is read.
    public AuditEntry {
        prevHash = prevHash.clone();
        entryHash = entryHash.clone();
    }

    @Override
    public byte[] prevHash() {
        return prevHash.clone();
    }

    @Override
    public byte[] entryHash() {
        return entryHash.clone();
    }

    /** The hash this entry should have, recomputed from its fields. */
    byte[] recompute() {
        return AuditHash.entry(tenant, seq, prevHash, occurredAt, type, actor, payload);
    }
}
