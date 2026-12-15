package io.github.taiwoteni.policyengine.tenancy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/** Tenant API keys: 256 random bits, stored only as their SHA-256. */
final class ApiKeys {

    private static final SecureRandom RANDOM = new SecureRandom();

    private ApiKeys() {}

    static String generate() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return "pe_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * A fast hash is enough here: the key is random with 256 bits of entropy, so there is nothing for a slow
     * password hash to protect against.
     */
    static byte[] hash(String key) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
