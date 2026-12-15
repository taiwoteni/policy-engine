package io.github.taiwoteni.policyengine.audit;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.EdECPrivateKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The Ed25519 key that signs checkpoints, and the public keys a checkpoint may be verified against.
 *
 * <p>The private key never goes in the database: that is what makes a checkpoint mean something to someone who
 * can write to the database. It comes from {@code audit.signing-key} (base64 PKCS#8) or from the file at
 * {@code audit.signing-key-file}, which is created on first start if it does not exist. With neither set, a
 * throwaway key is generated and its checkpoints stop verifying after a restart; fine for tests, not for anything
 * else.
 *
 * <p>Trusted public keys come from configuration too ({@code audit.trusted-public-keys}, base64 X.509), never
 * from the database, so an attacker cannot add their own key and re-sign. The current key is always trusted;
 * list retired keys there after a rotation.
 */
@Component
public final class SigningKeys {

    private static final Logger log = LoggerFactory.getLogger(SigningKeys.class);
    private static final String ALGORITHM = "Ed25519";

    public enum Check {
        VALID,
        UNKNOWN_KEY,
        BAD_SIGNATURE
    }

    private final PrivateKey privateKey;
    private final String keyId;
    private final String publicKeyBase64;
    private final Map<String, PublicKey> trusted = new LinkedHashMap<>();

    SigningKeys(
            @Value("${audit.signing-key:}") String inlineKey,
            @Value("${audit.signing-key-file:}") String keyFile,
            @Value("${audit.trusted-public-keys:}") List<String> trustedPublicKeys) {
        KeyPair pair = load(inlineKey, keyFile);
        this.privateKey = pair.getPrivate();
        byte[] publicBytes = pair.getPublic().getEncoded();
        this.publicKeyBase64 = Base64.getEncoder().encodeToString(publicBytes);
        this.keyId = keyId(publicBytes);
        trusted.put(keyId, pair.getPublic());
        for (String encoded : trustedPublicKeys) {
            if (!encoded.isBlank()) {
                byte[] bytes = Base64.getDecoder().decode(encoded.trim());
                trusted.put(keyId(bytes), publicKey(bytes));
            }
        }
        log.info("Audit checkpoints are signed with key {} (public key {})", keyId, publicKeyBase64);
    }

    public String keyId() {
        return keyId;
    }

    public String publicKey() {
        return publicKeyBase64;
    }

    byte[] sign(byte[] message) {
        try {
            Signature signature = Signature.getInstance(ALGORITHM);
            signature.initSign(privateKey);
            signature.update(message);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not sign a checkpoint", e);
        }
    }

    Check verify(String keyId, byte[] message, byte[] signatureBytes) {
        PublicKey key = trusted.get(keyId);
        if (key == null) {
            return Check.UNKNOWN_KEY;
        }
        try {
            Signature signature = Signature.getInstance(ALGORITHM);
            signature.initVerify(key);
            signature.update(message);
            return signature.verify(signatureBytes) ? Check.VALID : Check.BAD_SIGNATURE;
        } catch (GeneralSecurityException e) {
            return Check.BAD_SIGNATURE;
        }
    }

    /** A new key pair as base64 PKCS#8 (private) and X.509 (public). */
    public static String[] generateEncoded() {
        KeyPair pair = generate();
        return new String[] {
            Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded()),
            Base64.getEncoder().encodeToString(pair.getPublic().getEncoded())
        };
    }

    private static KeyPair load(String inlineKey, String keyFile) {
        if (!inlineKey.isBlank()) {
            return fromPrivate(Base64.getDecoder().decode(inlineKey.trim()));
        }
        if (!keyFile.isBlank()) {
            Path path = Path.of(keyFile);
            try {
                if (Files.exists(path)) {
                    return fromPrivate(Base64.getDecoder()
                            .decode(Files.readString(path, StandardCharsets.US_ASCII)
                                    .trim()));
                }
                KeyPair pair = generate();
                Path parent = path.toAbsolutePath().getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Files.writeString(
                        path,
                        Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded()) + "\n");
                try {
                    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
                } catch (UnsupportedOperationException e) {
                    log.warn("Could not restrict permissions on {}", path);
                }
                log.info("Generated a new audit signing key at {}", path);
                return pair;
            } catch (IOException e) {
                throw new UncheckedIOException("Could not read or create the audit signing key at " + path, e);
            }
        }
        log.warn("No audit signing key configured: using a throwaway key. Checkpoints will not verify after a"
                + " restart. Set AUDIT_SIGNING_KEY or AUDIT_SIGNING_KEY_FILE.");
        return generate();
    }

    private static KeyPair fromPrivate(byte[] pkcs8) {
        try {
            KeyFactory factory = KeyFactory.getInstance(ALGORITHM);
            EdECPrivateKey privateKey = (EdECPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            byte[] seed = privateKey
                    .getBytes()
                    .orElseThrow(() -> new IllegalStateException("The audit signing key has no seed"));
            // The JDK has no call that derives an Ed25519 public key from a private one. Key generation draws
            // exactly the 32-byte seed from its random source, so feeding it the stored seed rebuilds the pair.
            KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
            generator.initialize(NamedParameterSpec.ED25519, new FixedSeed(seed));
            KeyPair pair = generator.generateKeyPair();
            if (!Arrays.equals(pair.getPrivate().getEncoded(), privateKey.getEncoded())) {
                throw new IllegalStateException("Could not derive the public key of the audit signing key");
            }
            return pair;
        } catch (GeneralSecurityException | ClassCastException e) {
            throw new IllegalStateException("The audit signing key is not a valid Ed25519 PKCS#8 key", e);
        }
    }

    private static PublicKey publicKey(byte[] x509) {
        try {
            return KeyFactory.getInstance(ALGORITHM).generatePublic(new X509EncodedKeySpec(x509));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("A trusted public key is not a valid Ed25519 X.509 key", e);
        }
    }

    private static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A random source that returns one fixed seed. Used only to rebuild a key pair from its private key. */
    private static final class FixedSeed extends SecureRandom {

        private static final long serialVersionUID = 1L;

        private final byte[] seed;

        FixedSeed(byte[] seed) {
            this.seed = seed.clone();
        }

        @Override
        public void nextBytes(byte[] bytes) {
            if (bytes.length != seed.length) {
                throw new IllegalStateException("Unexpected request for " + bytes.length + " random bytes");
            }
            System.arraycopy(seed, 0, bytes, 0, seed.length);
        }
    }

    /** A short, stable name for a public key: the first 16 hex digits of its SHA-256. */
    private static String keyId(byte[] publicKey) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(publicKey);
            return HexFormat.of().formatHex(digest, 0, 8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
