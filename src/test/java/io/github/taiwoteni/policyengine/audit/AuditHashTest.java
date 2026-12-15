package io.github.taiwoteni.policyengine.audit;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuditHashTest {

    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final Instant AT = Instant.parse("2027-01-04T10:15:30.123456Z");

    @Test
    void theEncodingIsStableAndEveryFieldCounts() {
        byte[] base = AuditHash.entry(TENANT, 1, AuditHash.GENESIS, AT, "decision", "svc", "{\"a\":1}");

        // A known value, computed independently (Python's hashlib over the documented encoding). If this changes,
        // the format changed, and every existing log would stop verifying.
        assertThat(AuditHash.hex(base)).isEqualTo("9730f374dd1e7b07a84dce36a8cfa05e6c8bdd2ab6828c67cdfc0143bd52d713");
        assertThat(List.of(
                        AuditHash.entry(UUID.randomUUID(), 1, AuditHash.GENESIS, AT, "decision", "svc", "{\"a\":1}"),
                        AuditHash.entry(TENANT, 2, AuditHash.GENESIS, AT, "decision", "svc", "{\"a\":1}"),
                        AuditHash.entry(TENANT, 1, base, AT, "decision", "svc", "{\"a\":1}"),
                        AuditHash.entry(
                                TENANT, 1, AuditHash.GENESIS, AT.plusNanos(1000), "decision", "svc", "{\"a\":1}"),
                        AuditHash.entry(TENANT, 1, AuditHash.GENESIS, AT, "decisio", "nsvc", "{\"a\":1}"),
                        AuditHash.entry(TENANT, 1, AuditHash.GENESIS, AT, "decision", "svc", "{\"a\":2}")))
                .allSatisfy(other -> assertThat(other).isNotEqualTo(base));
    }

    @Test
    void lengthPrefixesStopFieldsFromRunningTogether() {
        // Without lengths, "decisio" + "nsvc" and "decision" + "svc" would hash the same bytes.
        assertThat(AuditHash.entry(TENANT, 1, AuditHash.GENESIS, AT, "decisio", "nsvc", "{}"))
                .isNotEqualTo(AuditHash.entry(TENANT, 1, AuditHash.GENESIS, AT, "decision", "svc", "{}"));
    }

    @Test
    void signingKeysRoundTripAndRejectForgeries() {
        String[] pair = SigningKeys.generateEncoded();
        SigningKeys keys = new SigningKeys(pair[0], "", List.of());
        SigningKeys other = new SigningKeys("", "", List.of());
        byte[] message = AuditHash.checkpointMessage(TENANT, 10, AuditHash.GENESIS, AT);

        assertThat(keys.publicKey()).isEqualTo(pair[1]);
        assertThat(keys.verify(keys.keyId(), message, keys.sign(message))).isEqualTo(SigningKeys.Check.VALID);
        assertThat(keys.verify(other.keyId(), message, other.sign(message))).isEqualTo(SigningKeys.Check.UNKNOWN_KEY);
        byte[] tampered = AuditHash.checkpointMessage(TENANT, 11, AuditHash.GENESIS, AT);
        assertThat(keys.verify(keys.keyId(), tampered, keys.sign(message))).isEqualTo(SigningKeys.Check.BAD_SIGNATURE);

        // A retired key listed as trusted still verifies its old checkpoints.
        SigningKeys rotated = new SigningKeys("", "", List.of(pair[1]));
        assertThat(rotated.verify(keys.keyId(), message, keys.sign(message))).isEqualTo(SigningKeys.Check.VALID);
        assertThat(Base64.getDecoder().decode(keys.publicKey())).hasSize(44);
    }
}
