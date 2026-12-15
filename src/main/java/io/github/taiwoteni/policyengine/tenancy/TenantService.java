package io.github.taiwoteni.policyengine.tenancy;

import io.github.taiwoteni.policyengine.api.ApiException;
import io.github.taiwoteni.policyengine.audit.AuditLog;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TenantService {

    public record CreatedTenant(UUID id, String name, String apiKey) {}

    public record TenantSummary(UUID id, String name, long policyVersion, Instant createdAt) {}

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final AuditLog audit;

    TenantService(JdbcClient jdbc, TenantScope scope, AuditLog audit) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.audit = audit;
    }

    /** Creates a tenant and starts its audit chain. The API key is returned here and never again. */
    @Transactional
    public CreatedTenant create(String name) {
        if (name == null || name.isBlank() || name.length() > 100) {
            throw ApiException.badRequest("name must be 1-100 characters");
        }
        String apiKey = ApiKeys.generate();
        UUID id;
        try {
            id = jdbc.sql("insert into tenants (name, api_key_hash) values (:name, :hash) returning id")
                    .param("name", name)
                    .param("hash", ApiKeys.hash(apiKey))
                    .query(UUID.class)
                    .single();
        } catch (DuplicateKeyException e) {
            throw new ApiException(HttpStatus.CONFLICT, "Conflict", "A tenant named '" + name + "' already exists.");
        }
        scope.enter(id);
        audit.start(id);
        audit.append(id, "tenant.created", "admin", Map.of("name", name));
        return new CreatedTenant(id, name, apiKey);
    }

    /** The tenant an API key belongs to. Runs as the login role, before any tenant is in scope. */
    public Optional<UUID> findByApiKey(String apiKey) {
        return jdbc.sql("select id from tenants where api_key_hash = :hash")
                .param("hash", ApiKeys.hash(apiKey))
                .query(UUID.class)
                .optional();
    }

    public List<UUID> ids() {
        return jdbc.sql("select id from tenants order by created_at, id")
                .query(UUID.class)
                .list();
    }

    public List<TenantSummary> list() {
        return jdbc.sql("select id, name, policy_version, created_at from tenants order by created_at, id")
                .query((rs, n) -> new TenantSummary(
                        rs.getObject("id", UUID.class),
                        rs.getString("name"),
                        rs.getLong("policy_version"),
                        rs.getObject("created_at", OffsetDateTime.class).toInstant()))
                .list();
    }
}
