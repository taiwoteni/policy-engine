package io.github.taiwoteni.policyengine.policy;

import java.util.List;
import java.util.Set;

/**
 * One policy statement: who ({@code roles}) may or may not ({@code effect}) do what ({@code actions}) to which
 * resources ({@code resources}), and under which conditions ({@code when}). An empty role set means any principal.
 */
public record Statement(
        String id, Effect effect, List<String> actions, List<String> resources, Set<String> roles, Condition when) {

    public Statement {
        actions = List.copyOf(actions);
        resources = List.copyOf(resources);
        roles = Set.copyOf(roles);
    }

    /** Whether the statement is about this request at all. Its condition is checked separately. */
    public boolean targets(String action, String resource, Set<String> principalRoles) {
        return anyMatch(actions, action) && anyMatch(resources, resource) && hasRole(principalRoles);
    }

    /** The actions named without a wildcard, for simulations that ask "what could this user do?". */
    public List<String> concreteActions() {
        return actions.stream().filter(a -> a.indexOf('*') < 0).toList();
    }

    private boolean hasRole(Set<String> principalRoles) {
        if (roles.isEmpty()) {
            return true;
        }
        for (String role : principalRoles) {
            if (roles.contains(role)) {
                return true;
            }
        }
        return false;
    }

    private static boolean anyMatch(List<String> patterns, String value) {
        for (String pattern : patterns) {
            if (Glob.matches(pattern, value)) {
                return true;
            }
        }
        return false;
    }
}
