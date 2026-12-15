package io.github.taiwoteni.policyengine.audit;

import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Locale;
import java.util.UUID;

/**
 * What the verifier found for one tenant. {@code problem} is the first thing wrong, in chain order, or null when
 * the whole log checks out. {@code unsignedEntries} counts the entries after the newest checkpoint, which only the
 * chain protects so far.
 */
public record VerificationReport(
        UUID tenant,
        boolean intact,
        long entriesChecked,
        long headSeq,
        int checkpointsChecked,
        long lastCheckpointSeq,
        long unsignedEntries,
        Problem problem,
        long millis) {

    public enum Kind {
        /** An entry's stored hash does not match its contents: the entry was edited. */
        HASH_MISMATCH,
        /** An entry does not point at the previous entry's hash: an entry was replaced or inserted. */
        BROKEN_LINK,
        /** A sequence number is missing: an entry was deleted. */
        MISSING_ENTRY,
        /** The chain ends before the recorded head: entries at the end were deleted, or the head was altered. */
        HEAD_MISMATCH,
        /** A signed checkpoint does not match the chain: entries up to it were rewritten after it was signed. */
        CHECKPOINT_MISMATCH,
        /** A checkpoint's signature is not valid for its contents. */
        BAD_SIGNATURE,
        /** A checkpoint is signed by a key that is not trusted. */
        UNTRUSTED_KEY;

        @JsonValue
        public String json() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /** {@code seq} is where the problem shows; {@code detail} says what was expected and what was found. */
    public record Problem(Kind kind, long seq, String detail) {}
}
