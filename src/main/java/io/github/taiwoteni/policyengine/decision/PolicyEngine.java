package io.github.taiwoteni.policyengine.decision;

import io.github.taiwoteni.policyengine.policy.Effect;
import io.github.taiwoteni.policyengine.policy.EvaluationException;
import io.github.taiwoteni.policyengine.policy.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * The single decision function. Deny overrides:
 *
 * <ol>
 *   <li>Every statement whose actions, resources and roles cover the request has its condition evaluated.
 *   <li>If any deny statement holds, the answer is deny.
 *   <li>If a deny statement's condition cannot be evaluated, the answer is also deny: when in doubt, refuse.
 *   <li>Otherwise, if any allow statement holds, the answer is allow.
 *   <li>Otherwise the answer is deny: nothing is allowed by default.
 * </ol>
 *
 * Order never matters, so adding a statement cannot reorder anything else. An allow whose condition errors
 * simply does not apply. A pure function: no I/O, no clock, no shared state.
 */
public final class PolicyEngine {

    private PolicyEngine() {}

    public static Decision decide(PolicySet policies, DecisionInput input) {
        String resource = input.resource();
        List<String> allows = new ArrayList<>(2);
        List<String> denies = new ArrayList<>(2);
        List<String> erroredDenies = new ArrayList<>(0);
        List<Decision.Problem> errors = new ArrayList<>(0);

        for (Statement statement : policies.statements()) {
            if (!statement.targets(input.action(), resource, input.roles())) {
                continue;
            }
            try {
                if (statement.when().test(input)) {
                    (statement.effect() == Effect.DENY ? denies : allows).add(statement.id());
                }
            } catch (EvaluationException e) {
                errors.add(new Decision.Problem(statement.id(), e.getMessage()));
                if (statement.effect() == Effect.DENY) {
                    erroredDenies.add(statement.id());
                }
            }
        }

        if (!denies.isEmpty()) {
            return new Decision(Effect.DENY, Decision.Reason.DENIED, denies.getFirst(), allows, denies, errors);
        }
        if (!erroredDenies.isEmpty()) {
            return new Decision(
                    Effect.DENY, Decision.Reason.DENY_ERRORED, erroredDenies.getFirst(), allows, denies, errors);
        }
        if (!allows.isEmpty()) {
            return new Decision(Effect.ALLOW, Decision.Reason.ALLOWED, allows.getFirst(), allows, denies, errors);
        }
        return new Decision(Effect.DENY, Decision.Reason.NO_MATCHING_ALLOW, null, allows, denies, errors);
    }
}
