package io.github.taiwoteni.policyengine.policy;

import tools.jackson.databind.JsonNode;

/** What a condition can read: the principal, the resource and the request context. */
@FunctionalInterface
public interface Facts {

    /** The value at the reference, or {@code null} if it is not set. */
    JsonNode lookup(Operand.Ref ref);
}
