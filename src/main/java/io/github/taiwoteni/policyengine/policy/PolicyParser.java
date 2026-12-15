package io.github.taiwoteni.policyengine.policy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/**
 * Turns a JSON policy document into a {@link Statement}, or reports every problem with it at once.
 *
 * <pre>{@code
 * {
 *   "effect": "allow",
 *   "actions": ["invoice:approve"],
 *   "resources": ["invoice/*"],
 *   "roles": ["approver"],
 *   "when": {"all": [
 *     {"lt": ["resource.amount", "principal.approvalLimit"]},
 *     {"eq": ["resource.region", "principal.region"]}
 *   ]}
 * }
 * }</pre>
 *
 * Strings that start with {@code principal.}, {@code resource.} or {@code context.} are references; any other
 * string is a literal. {@code {"value": ...}} writes a literal that would otherwise read as a reference.
 */
public final class PolicyParser {

    /** Limits on one statement's condition, so a single policy cannot make every decision slow. */
    public static final int MAX_CONDITION_NODES = 200;

    public static final int MAX_CONDITION_DEPTH = 16;

    public static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,99}");
    public static final Pattern ROLE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");
    public static final Pattern ACTION = Pattern.compile("\\*|[A-Za-z0-9][A-Za-z0-9._:-]{0,99}\\*?");
    public static final Pattern RESOURCE = Pattern.compile("[A-Za-z0-9*][A-Za-z0-9._:/@*-]{0,199}");
    private static final Pattern PATH_SEGMENT = Pattern.compile("[A-Za-z0-9_-]{1,64}");

    private static final Set<String> KEYS =
            Set.of("id", "description", "effect", "actions", "resources", "roles", "when");
    private static final Map<String, Condition.Op> COMPARISONS = Map.of(
            "eq", Condition.Op.EQ,
            "ne", Condition.Op.NE,
            "lt", Condition.Op.LT,
            "lte", Condition.Op.LTE,
            "gt", Condition.Op.GT,
            "gte", Condition.Op.GTE);

    private final List<String> problems = new ArrayList<>();
    private int nodes;

    private PolicyParser() {}

    /**
     * Parses one statement. The id comes from the URL or the draft; if the document also carries an id, the two
     * must agree.
     */
    public static Statement parse(String id, JsonNode document) {
        return new PolicyParser().statement(id, document);
    }

    private Statement statement(String id, JsonNode doc) {
        if (id == null || !ID.matcher(id).matches()) {
            problems.add("id: must be 1-100 letters, digits, '.', '_' or '-', starting with a letter or digit");
        }
        if (doc == null || !doc.isObject()) {
            problems.add("/: must be a JSON object");
            throw new PolicyException(problems);
        }
        for (String key : doc.propertyNames()) {
            if (!KEYS.contains(key)) {
                problems.add("/" + key + ": unknown field");
            }
        }
        JsonNode docId = doc.get("id");
        if (docId != null && !(docId.isString() && docId.stringValue().equals(id))) {
            problems.add("/id: does not match the policy id '" + id + "'");
        }
        JsonNode description = doc.get("description");
        if (description != null && !description.isString()) {
            problems.add("/description: must be a string");
        }

        Effect effect = effect(doc.get("effect"));
        List<String> actions = strings(doc.get("actions"), "/actions", ACTION, true);
        List<String> resources = strings(doc.get("resources"), "/resources", RESOURCE, true);
        List<String> roles = doc.has("roles") ? strings(doc.get("roles"), "/roles", ROLE, false) : List.of();
        Condition when = doc.has("when") ? condition(doc.get("when"), "/when", 1) : Condition.Always.INSTANCE;

        if (!problems.isEmpty()) {
            throw new PolicyException(problems);
        }
        return new Statement(id, effect, actions, resources, new LinkedHashSet<>(roles), when);
    }

    private Effect effect(JsonNode node) {
        if (node != null && node.isString()) {
            switch (node.stringValue()) {
                case "allow":
                    return Effect.ALLOW;
                case "deny":
                    return Effect.DENY;
                default:
                    break;
            }
        }
        problems.add("/effect: must be \"allow\" or \"deny\"");
        return Effect.DENY;
    }

    private List<String> strings(JsonNode node, String path, Pattern pattern, boolean required) {
        if (node == null || !node.isArray() || (required && node.isEmpty())) {
            problems.add(path + ": must be " + (required ? "a non-empty" : "an") + " array of strings");
            return List.of();
        }
        List<String> values = new ArrayList<>();
        int i = 0;
        for (JsonNode element : node) {
            if (element.isString() && pattern.matcher(element.stringValue()).matches()) {
                values.add(element.stringValue());
            } else {
                problems.add(path + "/" + i + ": " + element + " is not a valid value");
            }
            i++;
        }
        return values;
    }

    private Condition condition(JsonNode node, String path, int depth) {
        if (++nodes > MAX_CONDITION_NODES) {
            if (nodes == MAX_CONDITION_NODES + 1) {
                problems.add(path + ": the condition has more than " + MAX_CONDITION_NODES + " parts");
            }
            return Condition.Always.INSTANCE;
        }
        if (depth > MAX_CONDITION_DEPTH) {
            problems.add(path + ": conditions nest deeper than " + MAX_CONDITION_DEPTH + " levels");
            return Condition.Always.INSTANCE;
        }
        if (node == null || !node.isObject() || node.size() != 1) {
            problems.add(path + ": must be an object with exactly one operator, such as {\"eq\": [a, b]}");
            return Condition.Always.INSTANCE;
        }
        String op = node.propertyNames().iterator().next();
        JsonNode args = node.get(op);
        String here = path + "/" + op;
        switch (op) {
            case "all", "any" -> {
                if (!args.isArray() || args.isEmpty()) {
                    problems.add(here + ": must be a non-empty array of conditions");
                    return Condition.Always.INSTANCE;
                }
                List<Condition> items = new ArrayList<>();
                int i = 0;
                for (JsonNode child : args) {
                    items.add(condition(child, here + "/" + i++, depth + 1));
                }
                return op.equals("all") ? new Condition.All(items) : new Condition.Any(items);
            }
            case "not" -> {
                return new Condition.Not(condition(args, here, depth + 1));
            }
            case "has" -> {
                Operand operand = operand(args, here);
                if (operand instanceof Operand.Ref ref) {
                    return new Condition.Has(ref);
                }
                problems.add(here + ": must be a reference such as \"principal.region\"");
                return Condition.Always.INSTANCE;
            }
            default -> {
                Condition.Op comparison = COMPARISONS.get(op);
                if (comparison == null && !op.equals("in")) {
                    problems.add(here + ": unknown operator; use one of all, any, not, has, in, "
                            + String.join(
                                    ", ",
                                    Arrays.stream(Condition.Op.values())
                                            .map(o -> o.name().toLowerCase(Locale.ROOT))
                                            .toList()));
                    return Condition.Always.INSTANCE;
                }
                if (!args.isArray() || args.size() != 2) {
                    problems.add(here + ": must be an array of exactly two operands");
                    return Condition.Always.INSTANCE;
                }
                Operand left = operand(args.get(0), here + "/0");
                Operand right = operand(args.get(1), here + "/1");
                if (left == null || right == null) {
                    return Condition.Always.INSTANCE;
                }
                return comparison == null
                        ? new Condition.In(left, right)
                        : new Condition.Compare(comparison, left, right);
            }
        }
    }

    private Operand operand(JsonNode node, String path) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            problems.add(path + ": operand is missing or null");
            return null;
        }
        if (node.isString()) {
            String text = node.stringValue();
            Operand.Scope scope = scopeOf(text);
            if (scope == null) {
                return new Operand.Literal(node);
            }
            List<String> segments =
                    List.of(text.substring(text.indexOf('.') + 1).split("\\.", -1));
            for (String segment : segments) {
                if (!PATH_SEGMENT.matcher(segment).matches()) {
                    problems.add(path + ": '" + text + "' is not a valid reference");
                    return null;
                }
            }
            return new Operand.Ref(scope, segments, text);
        }
        if (node.isNumber() || node.isBoolean()) {
            return new Operand.Literal(node);
        }
        if (node.isArray()) {
            for (JsonNode element : node) {
                if (!(element.isString() || element.isNumber() || element.isBoolean())) {
                    problems.add(path + ": list literals may hold only strings, numbers and booleans");
                    return null;
                }
            }
            return new Operand.Literal(node);
        }
        if (node.isObject()
                && node.size() == 1
                && node.has("value")
                && !node.get("value").isNull()) {
            return new Operand.Literal(node.get("value"));
        }
        problems.add(path + ": must be a reference, a string, a number, a boolean, a list or {\"value\": ...}");
        return null;
    }

    private static Operand.Scope scopeOf(String text) {
        if (text.startsWith("principal.")) {
            return Operand.Scope.PRINCIPAL;
        }
        if (text.startsWith("resource.")) {
            return Operand.Scope.RESOURCE;
        }
        if (text.startsWith("context.")) {
            return Operand.Scope.CONTEXT;
        }
        return null;
    }
}
