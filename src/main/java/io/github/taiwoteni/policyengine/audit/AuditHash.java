package io.github.taiwoteni.policyengine.audit;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.UUID;

/**
 * The exact bytes that are hashed and signed. Each field is written as a 4-byte big-endian length followed by
 * its UTF-8 bytes, so no choice of field values can make two different entries encode the same way. A domain
 * tag in front keeps an entry hash from ever being mistaken for a checkpoint message, or for a later format.
 *
 * <p>The format is public on purpose: anyone can recompute it, including from SQL (see
 * {@code scripts/tamper-demo.sh}). The chain makes tampering visible; it does not depend on the format being secret.
 */
public final class AuditHash {

    /** The previous hash of the first entry in every chain. */
    static final byte[] GENESIS = new byte[32];

    private static final String ENTRY_TAG = "policy-engine/audit-entry/v1";
    private static final String CHECKPOINT_TAG = "policy-engine/audit-checkpoint/v1";
    private static final HexFormat HEX = HexFormat.of();

    private AuditHash() {}

    public static byte[] entry(
            UUID tenant, long seq, byte[] prevHash, Instant occurredAt, String type, String actor, String payload) {
        return sha256(encode(
                ENTRY_TAG,
                tenant.toString(),
                Long.toString(seq),
                HEX.formatHex(prevHash),
                Long.toString(micros(occurredAt)),
                type,
                actor,
                payload));
    }

    /** What a checkpoint's signature covers. */
    static byte[] checkpointMessage(UUID tenant, long seq, byte[] entryHash, Instant signedAt) {
        return encode(
                CHECKPOINT_TAG,
                tenant.toString(),
                Long.toString(seq),
                HEX.formatHex(entryHash),
                Long.toString(micros(signedAt)));
    }

    /** Timestamps are stored and hashed at microsecond precision, which is what Postgres keeps. */
    static Instant truncate(Instant instant) {
        return instant.truncatedTo(ChronoUnit.MICROS);
    }

    static String hex(byte[] bytes) {
        return HEX.formatHex(bytes);
    }

    private static long micros(Instant instant) {
        return ChronoUnit.MICROS.between(Instant.EPOCH, instant);
    }

    private static byte[] encode(String... fields) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(256);
        for (String field : fields) {
            byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
            out.writeBytes(ByteBuffer.allocate(4).putInt(bytes.length).array());
            out.writeBytes(bytes);
        }
        return out.toByteArray();
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
