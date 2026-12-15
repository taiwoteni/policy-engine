package io.github.taiwoteni.policyengine.policy;

import java.math.BigDecimal;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * The {@code when} part of a statement: a small expression tree read from JSON. Evaluation returns true or
 * false, or throws {@link EvaluationException} when it cannot decide (a missing attribute, a type mismatch).
 */
public sealed interface Condition {

    boolean test(Facts facts);

    /** A statement with no {@code when}. */
    enum Always implements Condition {
        INSTANCE;

        @Override
        public boolean test(Facts facts) {
            return true;
        }
    }

    record All(List<Condition> items) implements Condition {

        public All {
            items = List.copyOf(items);
        }

        @Override
        public boolean test(Facts facts) {
            for (Condition item : items) {
                if (!item.test(facts)) {
                    return false;
                }
            }
            return true;
        }
    }

    record Any(List<Condition> items) implements Condition {

        public Any {
            items = List.copyOf(items);
        }

        @Override
        public boolean test(Facts facts) {
            for (Condition item : items) {
                if (item.test(facts)) {
                    return true;
                }
            }
            return false;
        }
    }

    record Not(Condition item) implements Condition {

        @Override
        public boolean test(Facts facts) {
            return !item.test(facts);
        }
    }

    /** True when the attribute is set. The safe way to branch on an attribute that may be missing. */
    record Has(Operand.Ref ref) implements Condition {

        @Override
        public boolean test(Facts facts) {
            JsonNode value = facts.lookup(ref);
            return value != null && !value.isNull() && !value.isMissingNode();
        }
    }

    enum Op {
        EQ,
        NE,
        LT,
        LTE,
        GT,
        GTE
    }

    record Compare(Op op, Operand left, Operand right) implements Condition {

        @Override
        public boolean test(Facts facts) {
            JsonNode a = left.value(facts);
            JsonNode b = right.value(facts);
            return switch (op) {
                case EQ -> same(a, b);
                case NE -> !same(a, b);
                case LT -> order(a, b) < 0;
                case LTE -> order(a, b) <= 0;
                case GT -> order(a, b) > 0;
                case GTE -> order(a, b) >= 0;
            };
        }

        private int order(JsonNode a, JsonNode b) {
            if (!a.isNumber() || !b.isNumber()) {
                throw new EvaluationException(op.name().toLowerCase(java.util.Locale.ROOT) + " needs two numbers, got "
                        + left.text() + " and " + right.text());
            }
            return a.decimalValue().compareTo(b.decimalValue());
        }
    }

    /** True when the needle equals any element of the haystack, which must be an array. */
    record In(Operand needle, Operand haystack) implements Condition {

        @Override
        public boolean test(Facts facts) {
            JsonNode value = needle.value(facts);
            JsonNode list = haystack.value(facts);
            if (!list.isArray()) {
                throw new EvaluationException("in needs a list, got " + haystack.text());
            }
            for (JsonNode element : list) {
                if (same(value, element)) {
                    return true;
                }
            }
            return false;
        }
    }

    /** JSON equality, except that numbers compare by value: 100 equals 100.0. */
    private static boolean same(JsonNode a, JsonNode b) {
        if (a.isNumber() && b.isNumber()) {
            BigDecimal x = a.decimalValue();
            return x.compareTo(b.decimalValue()) == 0;
        }
        return a.equals(b);
    }
}
