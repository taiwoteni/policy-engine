package io.github.taiwoteni.policyengine.decision;

import io.github.taiwoteni.policyengine.policy.Statement;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.TreeSet;

/**
 * A tenant's statements at one policy version, sorted by id so that decisions, and the statement each one
 * names, never depend on the order rows came back from the database.
 */
public record PolicySet(long version, List<Statement> statements) {

    public PolicySet {
        statements = List.copyOf(
                statements.stream().sorted(Comparator.comparing(Statement::id)).toList());
    }

    public static PolicySet of(long version, Collection<Statement> statements) {
        return new PolicySet(version, List.copyOf(statements));
    }

    /** Every action named without a wildcard, sorted. */
    public List<String> concreteActions() {
        TreeSet<String> actions = new TreeSet<>();
        statements.forEach(s -> actions.addAll(s.concreteActions()));
        return List.copyOf(actions);
    }
}
