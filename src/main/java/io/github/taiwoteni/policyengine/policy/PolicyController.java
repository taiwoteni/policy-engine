package io.github.taiwoteni.policyengine.policy;

import io.github.taiwoteni.policyengine.api.Caller;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping("/api/policies")
class PolicyController {

    private final PolicyService policies;

    PolicyController(PolicyService policies) {
        this.policies = policies;
    }

    /** Creates or replaces one statement. A document that does not parse is refused with every problem listed. */
    @PutMapping("/{id}")
    PolicyService.Policy put(
            @RequestAttribute(Caller.ATTRIBUTE) Caller caller,
            @PathVariable String id,
            @RequestBody JsonNode document) {
        return policies.put(caller, id, document);
    }

    @GetMapping
    List<PolicyService.Policy> list(@RequestAttribute(Caller.ATTRIBUTE) Caller caller) {
        return policies.list(caller.tenant());
    }

    @GetMapping("/{id}")
    PolicyService.Policy get(@RequestAttribute(Caller.ATTRIBUTE) Caller caller, @PathVariable String id) {
        return policies.get(caller.tenant(), id);
    }

    @DeleteMapping("/{id}")
    ResponseEntity<Void> delete(@RequestAttribute(Caller.ATTRIBUTE) Caller caller, @PathVariable String id) {
        policies.delete(caller, id);
        return ResponseEntity.noContent().build();
    }
}
