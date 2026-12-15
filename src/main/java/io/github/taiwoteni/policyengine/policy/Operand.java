package io.github.taiwoteni.policyengine.policy;

import java.util.List;
import tools.jackson.databind.JsonNode;

/** One side of a comparison: a reference to an attribute, or a literal value. */
public sealed interface Operand {

    /** The value, or an {@link EvaluationException} if a reference points at nothing. */
    JsonNode value(Facts facts);

    /** The operand as it appears in a policy document, for error messages. */
    String text();

    enum Scope {
        PRINCIPAL,
        RESOURCE,
        CONTEXT
    }

    /** {@code principal.region}, {@code resource.amount}, {@code context.ip}: a scope and a path into it. */
    record Ref(Scope scope, List<String> path, String text) implements Operand {

        public Ref {
            path = List.copyOf(path);
        }

        @Override
        public JsonNode value(Facts facts) {
            JsonNode value = facts.lookup(this);
            if (value == null || value.isNull() || value.isMissingNode()) {
                throw new EvaluationException(text + " is not set");
            }
            return value;
        }
    }

    record Literal(JsonNode value) implements Operand {

        @Override
        public JsonNode value(Facts facts) {
            return value;
        }

        @Override
        public String text() {
            return value.toString();
        }
    }
}
