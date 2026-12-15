package io.github.taiwoteni.policyengine.directory;

import io.github.taiwoteni.policyengine.api.ApiException;
import io.github.taiwoteni.policyengine.api.Caller;
import io.github.taiwoteni.policyengine.api.Inputs;
import io.github.taiwoteni.policyengine.audit.AuditLog;
import io.github.taiwoteni.policyengine.policy.PolicyParser;
import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.JsonNodeFactory;

/**
 * A tenant's roles, users and resources: the facts decisions are made about. Every change bumps the tenant's
 * policy version and is written to the audit log in the same transaction.
 */
@Service
public class DirectoryService {

    public record Role(String name, String description) {}

    public record User(String id, List<String> roles, JsonNode attributes, Instant updatedAt) {

        public User {
            roles = List.copyOf(roles);
        }
    }

    public record Resource(String type, String id, JsonNode attributes, Instant updatedAt) {}

    /** What a decision needs to know about the caller's principal. */
    public record Principal(String id, Set<String> roles, JsonNode attributes) {

        public Principal {
            roles = Set.copyOf(roles);
        }
    }

    private final JdbcClient jdbc;
    private final TenantScope scope;
    private final AuditLog audit;
    private final JsonMapper json;

    DirectoryService(JdbcClient jdbc, TenantScope scope, AuditLog audit, JsonMapper json) {
        this.jdbc = jdbc;
        this.scope = scope;
        this.audit = audit;
        this.json = json;
    }

    public Role putRole(Caller caller, String name, String description) {
        Inputs.require(PolicyParser.ROLE, name, "role");
        String text = description == null ? "" : description;
        if (text.length() > 500) {
            throw ApiException.badRequest("description must be at most 500 characters");
        }
        UUID tenant = caller.tenant();
        return scope.inTenant(tenant, () -> {
            jdbc.sql("""
                            insert into roles (tenant_id, name, description) values (:tenant, :name, :description)
                            on conflict (tenant_id, name) do update set description = excluded.description
                            """)
                    .param("tenant", tenant)
                    .param("name", name)
                    .param("description", text)
                    .update();
            scope.bumpPolicyVersion(tenant);
            audit.append(tenant, "role.put", caller.actor(), ordered("name", name, "description", text));
            return new Role(name, text);
        });
    }

    public List<Role> roles(UUID tenant) {
        return scope.readInTenant(
                tenant,
                () -> jdbc.sql("select name, description from roles where tenant_id = :tenant order by name")
                        .param("tenant", tenant)
                        .query((rs, n) -> new Role(rs.getString("name"), rs.getString("description")))
                        .list());
    }

    /** Creates or replaces a user: their attributes and their full set of roles. */
    public User putUser(Caller caller, String id, List<String> roles, JsonNode attributes) {
        Inputs.require(Inputs.ID, id, "user id");
        JsonNode attrs = Inputs.attributes(attributes, "attributes");
        TreeSet<String> roleSet = new TreeSet<>(roles == null ? List.of() : roles);
        roleSet.forEach(role -> Inputs.require(PolicyParser.ROLE, role, "role"));
        UUID tenant = caller.tenant();
        return scope.inTenant(tenant, () -> {
            if (!roleSet.isEmpty()) {
                List<String> known = jdbc.sql("select name from roles where tenant_id = :tenant and name in (:names)")
                        .param("tenant", tenant)
                        .param("names", roleSet)
                        .query(String.class)
                        .list();
                List<String> unknown = new ArrayList<>(roleSet);
                unknown.removeAll(known);
                if (!unknown.isEmpty()) {
                    throw ApiException.unprocessable(
                            "Unknown role", "These roles do not exist yet: " + String.join(", ", unknown));
                }
            }
            Instant updatedAt = jdbc.sql("""
                            insert into users (tenant_id, id, attributes) values (:tenant, :id, cast(:attrs as jsonb))
                            on conflict (tenant_id, id)
                                do update set attributes = excluded.attributes, updated_at = now()
                            returning updated_at
                            """)
                    .param("tenant", tenant)
                    .param("id", id)
                    .param("attrs", json.writeValueAsString(attrs))
                    .query(OffsetDateTime.class)
                    .single()
                    .toInstant();
            jdbc.sql("delete from user_roles where tenant_id = :tenant and user_id = :id")
                    .param("tenant", tenant)
                    .param("id", id)
                    .update();
            for (String role : roleSet) {
                jdbc.sql("insert into user_roles (tenant_id, user_id, role) values (:tenant, :id, :role)")
                        .param("tenant", tenant)
                        .param("id", id)
                        .param("role", role)
                        .update();
            }
            scope.bumpPolicyVersion(tenant);
            List<String> roleList = List.copyOf(roleSet);
            audit.append(tenant, "user.put", caller.actor(), ordered("id", id, "roles", roleList, "attributes", attrs));
            return new User(id, roleList, attrs, updatedAt);
        });
    }

    public User user(UUID tenant, String id) {
        return scope.readInTenant(tenant, () -> findUser(tenant, id))
                .orElseThrow(() -> ApiException.notFound("User", id));
    }

    public Resource putResource(Caller caller, String type, String id, JsonNode attributes) {
        Inputs.require(Inputs.RESOURCE_TYPE, type, "resource type");
        Inputs.require(Inputs.ID, id, "resource id");
        JsonNode attrs = Inputs.attributes(attributes, "attributes");
        UUID tenant = caller.tenant();
        return scope.inTenant(tenant, () -> {
            Instant updatedAt = jdbc.sql("""
                            insert into resources (tenant_id, type, id, attributes)
                            values (:tenant, :type, :id, cast(:attrs as jsonb))
                            on conflict (tenant_id, type, id)
                                do update set attributes = excluded.attributes, updated_at = now()
                            returning updated_at
                            """)
                    .param("tenant", tenant)
                    .param("type", type)
                    .param("id", id)
                    .param("attrs", json.writeValueAsString(attrs))
                    .query(OffsetDateTime.class)
                    .single()
                    .toInstant();
            scope.bumpPolicyVersion(tenant);
            audit.append(tenant, "resource.put", caller.actor(), ordered("type", type, "id", id, "attributes", attrs));
            return new Resource(type, id, attrs, updatedAt);
        });
    }

    public Resource resource(UUID tenant, String type, String id) {
        return scope.readInTenant(
                        tenant,
                        () -> jdbc.sql("""
                                select type, id, attributes::text as attributes, updated_at from resources
                                where tenant_id = :tenant and type = :type and id = :id
                                """)
                                .param("tenant", tenant)
                                .param("type", type)
                                .param("id", id)
                                .query((rs, n) -> new Resource(
                                        rs.getString("type"),
                                        rs.getString("id"),
                                        json.readTree(rs.getString("attributes")),
                                        rs.getObject("updated_at", OffsetDateTime.class)
                                                .toInstant()))
                                .optional())
                .orElseThrow(() -> ApiException.notFound("Resource", type + "/" + id));
    }

    /** The principal a decision is about, if the tenant knows them. Must run inside the tenant's scope. */
    public Optional<Principal> principal(UUID tenant, String id) {
        return findUser(tenant, id).map(u -> new Principal(u.id(), Set.copyOf(u.roles()), u.attributes()));
    }

    /** A resource's stored attributes, or none if it is not registered. Must run inside the tenant's scope. */
    public JsonNode resourceAttributes(UUID tenant, String type, String id) {
        return jdbc.sql("""
                        select attributes::text from resources where tenant_id = :tenant and type = :type and id = :id
                        """)
                .param("tenant", tenant)
                .param("type", type)
                .param("id", id)
                .query(String.class)
                .optional()
                .map(json::readTree)
                .orElseGet(JsonNodeFactory.instance::objectNode);
    }

    private Optional<User> findUser(UUID tenant, String id) {
        return jdbc.sql("""
                        select u.id, u.attributes::text as attributes, u.updated_at,
                               coalesce(array_agg(r.role order by r.role) filter (where r.role is not null), '{}') as roles
                        from users u
                        left join user_roles r on r.tenant_id = u.tenant_id and r.user_id = u.id
                        where u.tenant_id = :tenant and u.id = :id
                        group by u.id, u.attributes, u.updated_at
                        """)
                .param("tenant", tenant)
                .param("id", id)
                .query((rs, n) -> new User(
                        rs.getString("id"),
                        List.of((String[]) rs.getArray("roles").getArray()),
                        json.readTree(rs.getString("attributes")),
                        rs.getObject("updated_at", OffsetDateTime.class).toInstant()))
                .optional();
    }

    /** A small map that keeps its keys in the order given, so audit payloads read naturally. */
    static Map<String, Object> ordered(Object... keysAndValues) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            map.put((String) keysAndValues[i], keysAndValues[i + 1]);
        }
        return map;
    }
}
