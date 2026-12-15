package io.github.taiwoteni.policyengine.decision;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.taiwoteni.policyengine.api.ApiException;
import io.github.taiwoteni.policyengine.api.Caller;
import io.github.taiwoteni.policyengine.api.Inputs;
import io.github.taiwoteni.policyengine.audit.AuditEntry;
import io.github.taiwoteni.policyengine.audit.AuditLog;
import io.github.taiwoteni.policyengine.directory.DirectoryService;
import io.github.taiwoteni.policyengine.policy.PolicyParser;
import io.github.taiwoteni.policyengine.policy.PolicyService;
import io.github.taiwoteni.policyengine.policy.Statement;
import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Answers "may this principal do this action to this resource?" for a tenant, and records every answer.
 *
 * <p>Caching. Each tenant has a policy version, bumped in the same transaction as any change that can alter a
 * decision. Both caches key on it: the parsed policy set per (tenant, version), and whole decisions per
 * (tenant, version, request). A change makes every older entry unreachable the moment it commits, with no
 * eviction to get wrong and no stale window; old entries simply age out. The version is read at the start of
 * each request and everything else after it, so a cached answer is never older than the version it is filed
 * under.
 *
 * <p>Auditing. Cached or not, every decision is appended to the tenant's audit log in the same transaction. If
 * the entry cannot be written, the request fails and no answer is given.
 */
@Service
public class DecisionService {

    public record Request(
            String principal, String action, String resource, JsonNode resourceAttributes, JsonNode context) {}

    public record Outcome(Decision decision, long policyVersion, long auditSeq, boolean cached) {}

    public record Simulation(
            String principal, String resource, Long policyVersion, boolean draft, List<SimulatedDecision> results) {

        public Simulation {
            results = List.copyOf(results);
        }
    }

    public record SimulatedDecision(String action, Decision decision) {}

    private record SetKey(UUID tenant, long version) {}

    private record DecisionKey(
            UUID tenant,
            long version,
            String principal,
            String action,
            String resource,
            JsonNode resourceAttributes,
            JsonNode context) {}

    private record Target(String type, String id) {}

    private final TenantScope scope;
    private final PolicyService policies;
    private final DirectoryService directory;
    private final AuditLog audit;
    private final boolean cacheDecisions;
    private final Cache<SetKey, PolicySet> policySets;
    private final Cache<DecisionKey, Decision> decisions;

    DecisionService(
            TenantScope scope,
            PolicyService policies,
            DirectoryService directory,
            AuditLog audit,
            @Value("${decision.cache.enabled:true}") boolean cacheDecisions,
            @Value("${decision.cache.max-entries:100000}") long maxEntries) {
        this.scope = scope;
        this.policies = policies;
        this.directory = directory;
        this.audit = audit;
        this.cacheDecisions = cacheDecisions;
        this.policySets = Caffeine.newBuilder()
                .maximumSize(1_000)
                .expireAfterAccess(Duration.ofMinutes(30))
                .build();
        this.decisions = Caffeine.newBuilder()
                .maximumSize(maxEntries)
                .expireAfterWrite(Duration.ofMinutes(10))
                .build();
    }

    public Outcome decide(Caller caller, Request request) {
        Target target = target(request.resource());
        String principal = Inputs.require(Inputs.ID, request.principal(), "principal");
        String action = Inputs.require(PolicyParser.ACTION, request.action(), "action");
        if (action.contains("*")) {
            throw ApiException.badRequest("action must be a concrete action, not a pattern");
        }
        JsonNode extra = Inputs.attributes(request.resourceAttributes(), "resourceAttributes");
        JsonNode context = Inputs.attributes(request.context(), "context");
        UUID tenant = caller.tenant();

        return scope.inTenant(tenant, () -> {
            long version = scope.lockPolicyVersion(tenant);
            DecisionKey key = new DecisionKey(tenant, version, principal, action, request.resource(), extra, context);
            Decision decision = cacheDecisions ? decisions.getIfPresent(key) : null;
            boolean cached = decision != null;
            if (!cached) {
                decision = evaluate(tenant, policySet(tenant, version), principal, action, target, extra, context);
                if (cacheDecisions) {
                    decisions.put(key, decision);
                }
            }
            AuditEntry entry = audit.append(
                    tenant,
                    "decision",
                    caller.actor(),
                    payload(principal, action, request.resource(), extra, context, decision, version, cached));
            return new Outcome(decision, version, entry.seq(), cached);
        });
    }

    /**
     * What would this principal be allowed to do to this resource? Evaluates each action against the stored
     * policies, or against a draft set to try changes before saving them. Changes nothing and is not audited.
     */
    public Simulation simulate(UUID tenant, Request request, List<String> actions, List<JsonNode> draftPolicies) {
        Target target = target(request.resource());
        String principal = Inputs.require(Inputs.ID, request.principal(), "principal");
        JsonNode extra = Inputs.attributes(request.resourceAttributes(), "resourceAttributes");
        JsonNode context = Inputs.attributes(request.context(), "context");
        Optional<PolicySet> draft = Optional.ofNullable(draftPolicies).map(DecisionService::draftSet);

        return scope.readInTenant(tenant, () -> {
            long version = scope.policyVersion(tenant);
            PolicySet set = draft.orElseGet(() -> policySet(tenant, version));
            List<String> toTry = actions == null || actions.isEmpty() ? set.concreteActions() : actions;
            List<SimulatedDecision> results = new ArrayList<>();
            for (String action : toTry) {
                Inputs.require(PolicyParser.ACTION, action, "action");
                results.add(new SimulatedDecision(
                        action, evaluate(tenant, set, principal, action, target, extra, context)));
            }
            return new Simulation(
                    principal, request.resource(), draft.isPresent() ? null : version, draft.isPresent(), results);
        });
    }

    private Decision evaluate(
            UUID tenant,
            PolicySet set,
            String principalId,
            String action,
            Target target,
            JsonNode extra,
            JsonNode context) {
        Optional<DirectoryService.Principal> principal = directory.principal(tenant, principalId);
        if (principal.isEmpty()) {
            return Decision.unknownPrincipal();
        }
        ObjectNode resourceAttributes = (ObjectNode) directory.resourceAttributes(tenant, target.type(), target.id());
        // Attributes sent with the request add to, and override, the stored ones.
        resourceAttributes.setAll((ObjectNode) extra);
        DirectoryService.Principal p = principal.get();
        return PolicyEngine.decide(
                set,
                new DecisionInput(
                        p.id(),
                        p.roles(),
                        p.attributes(),
                        action,
                        target.type(),
                        target.id(),
                        resourceAttributes,
                        context));
    }

    private PolicySet policySet(UUID tenant, long version) {
        return policySets.get(new SetKey(tenant, version), key -> PolicySet.of(version, policies.statements(tenant)));
    }

    private static PolicySet draftSet(List<JsonNode> documents) {
        List<Statement> statements = new ArrayList<>();
        for (JsonNode document : documents) {
            JsonNode id = document == null ? null : document.get("id");
            if (id == null || !id.isString()) {
                throw ApiException.badRequest("every draft policy needs an \"id\"");
            }
            statements.add(PolicyParser.parse(id.stringValue(), document));
        }
        return PolicySet.of(0, statements);
    }

    private static Target target(String resource) {
        int slash = resource == null ? -1 : resource.indexOf('/');
        if (slash < 0) {
            throw ApiException.badRequest("resource must be written as type/id, for example invoice/INV-1");
        }
        return new Target(
                Inputs.require(Inputs.RESOURCE_TYPE, resource.substring(0, slash), "resource type"),
                Inputs.require(Inputs.ID, resource.substring(slash + 1), "resource id"));
    }

    private static Map<String, Object> payload(
            String principal,
            String action,
            String resource,
            JsonNode extra,
            JsonNode context,
            Decision decision,
            long version,
            boolean cached) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("principal", principal);
        payload.put("action", action);
        payload.put("resource", resource);
        if (!extra.isEmpty()) {
            payload.put("resourceAttributes", extra);
        }
        if (!context.isEmpty()) {
            payload.put("context", context);
        }
        payload.put("decision", decision.effect().json());
        payload.put("reason", decision.reason().json());
        payload.put("statement", decision.statement());
        payload.put("policyVersion", version);
        payload.put("cached", cached);
        return payload;
    }
}
