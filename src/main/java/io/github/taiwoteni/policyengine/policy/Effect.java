package io.github.taiwoteni.policyengine.policy;

import java.util.Locale;

/** What a statement does when it matches. */
public enum Effect {
    ALLOW,
    DENY;

    /** The lowercase form used in policy documents and API responses. */
    public String json() {
        return name().toLowerCase(Locale.ROOT);
    }
}
