package io.github.taiwoteni.policyengine.api;

import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;

/** Shapes of the identifiers and attribute maps the API accepts. */
public final class Inputs {

    /** User and resource ids. No '/', so {@code type/id} always splits at the first slash. */
    public static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}");

    public static final Pattern RESOURCE_TYPE = Pattern.compile("[a-z][a-z0-9_-]{0,63}");

    /** Attribute maps are kept small: they are read on every decision. */
    public static final int MAX_ATTRIBUTES_BYTES = 16 * 1024;

    private Inputs() {}

    public static String require(Pattern pattern, String value, String name) {
        if (value == null || !pattern.matcher(value).matches()) {
            throw ApiException.badRequest(name + " '" + value + "' is not valid; it must match " + pattern.pattern());
        }
        return value;
    }

    /** A JSON object of attributes, or an empty one when none were given. */
    public static JsonNode attributes(JsonNode node, String name) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return JsonNodeFactory.instance.objectNode();
        }
        if (!node.isObject()) {
            throw ApiException.badRequest(name + " must be a JSON object");
        }
        if (node.toString().length() > MAX_ATTRIBUTES_BYTES) {
            throw ApiException.badRequest(name + " must be under " + MAX_ATTRIBUTES_BYTES / 1024 + " KB");
        }
        return node;
    }
}
