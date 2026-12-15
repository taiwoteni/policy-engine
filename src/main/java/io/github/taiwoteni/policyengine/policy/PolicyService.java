package io.github.taiwoteni.policyengine.policy;

import io.github.taiwoteni.policyengine.api.ApiException;
import io.github.taiwoteni.policyengine.api.Caller;
import io.github.taiwoteni.policyengine.audit.AuditLog;
import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Stores policy statements as data. A document is parsed before it is saved, so a stored policy always
 * evaluates. Each save bumps the policy version and writes the full document to the audit log, which makes the
 * log the policy's history.
 */
@Service
public class PolicyService {

    public record Policy(String id, int revision, JsonNode document, Instant updatedAt) {}

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final AuditLog audit;
    private final JsonMapper json;

    PolicyService(JdbcClient jdbc, TenantScope scope, AuditLog audit, JsonMapper json) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.audit = audit;
        this.json = json;
    }

    public Policy put(Caller caller, String id, JsonNode document) {
        PolicyParser.parse(id, document);
        ObjectNode stored = ((ObjectNode) document).deepCopy();
        stored.remove("id");
        UUID tenant = caller.tenant();
        return scope.inTenant(tenant, () -> {
            Policy saved = jdbc.sql("""
                            insert into policies (tenant_id, id, document, revision)
                            values (:tenant, :id, cast(:doc as jsonb), 1)
                            on conflict (tenant_id, id) do update
                                set document = excluded.document,
                                    revision = policies.revision + 1,
                                    updated_at = now()
                            returning id, revision, updated_at
                            """)
                    .param("tenant", tenant)
                    .param("id", id)
                    .param("doc", json.writeValueAsString(stored))
                    .query((rs, n) -> new Policy(
                            rs.getString("id"),
                            rs.getInt("revision"),
                            stored,
                            rs.getObject("updated_at", OffsetDateTime.class).toInstant()))
                    .single();
            long version = scope.bumpPolicyVersion(tenant);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("id", id);
            payload.put("revision", saved.revision());
            payload.put("policyVersion", version);
            payload.put("document", stored);
            audit.append(tenant, "policy.put", caller.actor(), payload);
            return saved;
        });
    }

    public void delete(Caller caller, String id) {
        UUID tenant = caller.tenant();
        scope.inTenant(tenant, () -> {
            Integer revision = jdbc.sql(
                            "delete from policies where tenant_id = :tenant and id = :id returning revision")
                    .param("tenant", tenant)
                    .param("id", id)
                    .query(Integer.class)
                    .optional()
                    .orElseThrow(() -> ApiException.notFound("Policy", id));
            long version = scope.bumpPolicyVersion(tenant);
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("id", id);
            payload.put("revision", revision);
            payload.put("policyVersion", version);
            audit.append(tenant, "policy.deleted", caller.actor(), payload);
            return null;
        });
    }

    public Policy get(UUID tenant, String id) {
        return scope.readInTenant(
                        tenant, () -> query(tenant, "and id = :id", id).stream().findFirst())
                .orElseThrow(() -> ApiException.notFound("Policy", id));
    }

    public List<Policy> list(UUID tenant) {
        return scope.readInTenant(tenant, () -> query(tenant, "", null));
    }

    /** Every stored statement, parsed. Must run inside the tenant's scope. */
    public List<Statement> statements(UUID tenant) {
        return query(tenant, "", null).stream()
                .map(p -> PolicyParser.parse(p.id(), p.document()))
                .toList();
    }

    private List<Policy> query(UUID tenant, String filter, String id) {
        var statement = jdbc.sql("select id, revision, document::text as document, updated_at from policies"
                        + " where tenant_id = :tenant " + filter + " order by id")
                .param("tenant", tenant);
        if (id != null) {
            statement = statement.param("id", id);
        }
        return statement
                .query((rs, n) -> new Policy(
                        rs.getString("id"),
                        rs.getInt("revision"),
                        json.readTree(rs.getString("document")),
                        rs.getObject("updated_at", OffsetDateTime.class).toInstant()))
                .list();
    }
}
