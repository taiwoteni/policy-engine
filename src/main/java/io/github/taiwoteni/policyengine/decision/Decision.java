package io.github.taiwoteni.policyengine.decision;

import io.github.taiwoteni.policyengine.policy.Effect;
import java.util.List;
import java.util.Locale;

/**
 * The outcome of one decision and why: the statement that decided it, every statement that matched, and any
 * statement whose condition could not be evaluated.
 */
public record Decision(
        Effect effect,
        Reason reason,
        String statement,
        List<String> allows,
        List<String> denies,
        List<Problem> errors) {

    public Decision {
        allows = List.copyOf(allows);
        denies = List.copyOf(denies);
        errors = List.copyOf(errors);
    }

    public enum Reason {
        /** An allow statement matched and no deny did. */
        ALLOWED,
        /** A deny statement matched. Deny always wins. */
        DENIED,
        /** A deny statement's condition could not be evaluated, so the request is denied to be safe. */
        DENY_ERRORED,
        /** Nothing allowed it. The default. */
        NO_MATCHING_ALLOW,
        /** The principal is not in the tenant's directory. Decided before any statement is read. */
        UNKNOWN_PRINCIPAL;

        public String json() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /** A statement whose condition errored, and why. */
    public record Problem(String statement, String message) {}

    public boolean allowed() {
        return effect == Effect.ALLOW;
    }

    public static Decision unknownPrincipal() {
        return new Decision(Effect.DENY, Reason.UNKNOWN_PRINCIPAL, null, List.of(), List.of(), List.of());
    }
}
