package io.github.taiwoteni.policyengine.policy;

import java.util.List;

/** A policy document that does not parse. Lists every problem found, each with the path where it is. */
public final class PolicyException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final List<String> problems;

    public PolicyException(List<String> problems) {
        super(String.join("; ", problems));
        this.problems = List.copyOf(problems);
    }

    public List<String> problems() {
        return problems;
    }
}
