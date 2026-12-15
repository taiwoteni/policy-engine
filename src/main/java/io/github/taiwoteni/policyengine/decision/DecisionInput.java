package io.github.taiwoteni.policyengine.decision;

import io.github.taiwoteni.policyengine.policy.Facts;
import io.github.taiwoteni.policyengine.policy.Operand;
import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;

/**
 * Everything one decision depends on. Conditions read it through {@link Facts}: {@code principal.id},
 * {@code resource.type} and {@code resource.id} are built in; every other reference reads an attribute.
 */
public record DecisionInput(
        String principalId,
        Set<String> roles,
        JsonNode principalAttributes,
        String action,
        String resourceType,
        String resourceId,
        JsonNode resourceAttributes,
        JsonNode context)
        implements Facts {

    public DecisionInput {
        roles = Set.copyOf(roles);
    }

    /** The resource as statements name it: {@code type/id}. */
    public String resource() {
        return resourceType + "/" + resourceId;
    }

    @Override
    public JsonNode lookup(Operand.Ref ref) {
        List<String> path = ref.path();
        return switch (ref.scope()) {
            case PRINCIPAL -> path.equals(List.of("id")) ? text(principalId) : walk(principalAttributes, path);
            case RESOURCE -> {
                if (path.equals(List.of("type"))) {
                    yield text(resourceType);
                }
                yield path.equals(List.of("id")) ? text(resourceId) : walk(resourceAttributes, path);
            }
            case CONTEXT -> walk(context, path);
        };
    }

    private static JsonNode walk(JsonNode node, List<String> path) {
        JsonNode current = node;
        for (String segment : path) {
            if (current == null || !current.isObject()) {
                return null;
            }
            current = current.get(segment);
        }
        return current;
    }

    private static JsonNode text(String value) {
        return JsonNodeFactory.instance.stringNode(value);
    }
}
