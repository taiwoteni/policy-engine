package io.github.taiwoteni.policyengine.policy;

/**
 * A condition could not be evaluated: an attribute is missing or has the wrong type. The engine treats the
 * statement as erroring rather than as false, so a missing attribute can never satisfy a {@code not}.
 */
public final class EvaluationException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public EvaluationException(String message) {
        // No stack trace: these are expected outcomes on the decision path, not bugs.
        super(message, null, false, false);
    }
}
