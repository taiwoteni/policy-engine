package io.github.taiwoteni.policyengine.decision;

import io.github.taiwoteni.policyengine.api.Caller;
import java.util.List;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping("/api")
class DecisionController {

    record DecisionView(
            String decision,
            String reason,
            String statement,
            List<String> matchedAllows,
            List<String> matchedDenies,
            List<Decision.Problem> errors,
            long policyVersion,
            long auditSeq,
            boolean cached) {}

    record SimulationRequest(
            String principal,
            String resource,
            List<String> actions,
            JsonNode resourceAttributes,
            JsonNode context,
            List<JsonNode> policies) {}

    record SimulatedView(
            String action, String decision, String reason, String statement, List<Decision.Problem> errors) {}

    record SimulationView(
            String principal, String resource, Long policyVersion, boolean draft, List<SimulatedView> results) {}

    private final DecisionService decisions;

    DecisionController(DecisionService decisions) {
        this.decisions = decisions;
    }

    /** The decision point: allow or deny, the statement that decided it, and the audit entry recording it. */
    @PostMapping("/decisions")
    DecisionView decide(
            @RequestAttribute(Caller.ATTRIBUTE) Caller caller, @RequestBody DecisionService.Request request) {
        DecisionService.Outcome outcome = decisions.decide(caller, request);
        Decision d = outcome.decision();
        return new DecisionView(
                d.effect().json(),
                d.reason().json(),
                d.statement(),
                d.allows(),
                d.denies(),
                d.errors(),
                outcome.policyVersion(),
                outcome.auditSeq(),
                outcome.cached());
    }

    /** "What would this user be allowed to do?", optionally against draft policies. */
    @PostMapping("/simulations")
    SimulationView simulate(@RequestAttribute(Caller.ATTRIBUTE) Caller caller, @RequestBody SimulationRequest request) {
        DecisionService.Simulation simulation = decisions.simulate(
                caller.tenant(),
                new DecisionService.Request(
                        request.principal(), null, request.resource(), request.resourceAttributes(), request.context()),
                request.actions(),
                request.policies());
        return new SimulationView(
                simulation.principal(),
                simulation.resource(),
                simulation.policyVersion(),
                simulation.draft(),
                simulation.results().stream()
                        .map(r -> new SimulatedView(
                                r.action(),
                                r.decision().effect().json(),
                                r.decision().reason().json(),
                                r.decision().statement(),
                                r.decision().errors()))
                        .toList());
    }
}
