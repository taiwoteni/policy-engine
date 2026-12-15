package io.github.taiwoteni.policyengine.audit;

import io.github.taiwoteni.policyengine.api.ApiException;
import io.github.taiwoteni.policyengine.api.Caller;
import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The calling tenant's audit log: read it, verify it, checkpoint it. */
@RestController
@RequestMapping("/api/audit")
class AuditController {

    record EntryView(
            long seq, Instant occurredAt, String type, String actor, JsonNode payload, String prevHash, String hash) {}

    record CheckpointView(long seq, String entryHash, Instant signedAt, String keyId, String signature) {}

    record PublicKeyView(String keyId, String publicKey, String algorithm) {}

    private final TenantScope scope;
    private final AuditLog audit;
    private final AuditVerifier verifier;
    private final Checkpoints checkpoints;
    private final SigningKeys keys;
    private final JsonMapper json;

    AuditController(
            TenantScope scope,
            AuditLog audit,
            AuditVerifier verifier,
            Checkpoints checkpoints,
            SigningKeys keys,
            JsonMapper json) {
        this.scope = scope;
        this.audit = audit;
        this.verifier = verifier;
        this.checkpoints = checkpoints;
        this.keys = keys;
        this.json = json;
    }

    @GetMapping("/entries")
    List<EntryView> entries(
            @RequestAttribute(Caller.ATTRIBUTE) Caller caller,
            @RequestParam(defaultValue = "0") long after,
            @RequestParam(defaultValue = "100") int limit) {
        if (after < 0 || limit < 1 || limit > 1000) {
            throw ApiException.badRequest("after must be 0 or more and limit 1 to 1000");
        }
        return scope.readInTenant(caller.tenant(), () -> audit.entries(caller.tenant(), after, limit)).stream()
                .map(e -> new EntryView(
                        e.seq(),
                        e.occurredAt(),
                        e.type(),
                        e.actor(),
                        json.readTree(e.payload()),
                        AuditHash.hex(e.prevHash()),
                        AuditHash.hex(e.entryHash())))
                .toList();
    }

    /** Walks the whole chain now. Takes about a second per 100,000 entries; see the README. */
    @GetMapping("/verification")
    VerificationReport verify(@RequestAttribute(Caller.ATTRIBUTE) Caller caller) {
        return verifier.verify(caller.tenant());
    }

    @GetMapping("/checkpoints")
    List<CheckpointView> checkpoints(@RequestAttribute(Caller.ATTRIBUTE) Caller caller) {
        return scope.readInTenant(caller.tenant(), () -> checkpoints.list(caller.tenant())).stream()
                .map(AuditController::view)
                .toList();
    }

    /** Signs the current head now instead of waiting for the next scheduled checkpoint. */
    @PostMapping("/checkpoints")
    ResponseEntity<CheckpointView> checkpoint(@RequestAttribute(Caller.ATTRIBUTE) Caller caller) {
        return checkpoints
                .checkpoint(caller.tenant())
                .map(c -> ResponseEntity.status(HttpStatus.CREATED).body(view(c)))
                .orElseGet(() -> ResponseEntity.noContent().build());
    }

    /** The key checkpoints are signed with, for anyone who wants to verify them independently. */
    @GetMapping("/public-key")
    PublicKeyView publicKey() {
        return new PublicKeyView(keys.keyId(), keys.publicKey(), "Ed25519");
    }

    private static CheckpointView view(Checkpoints.Checkpoint c) {
        return new CheckpointView(
                c.seq(),
                AuditHash.hex(c.entryHash()),
                c.signedAt(),
                c.keyId(),
                Base64.getEncoder().encodeToString(c.signature()));
    }
}
