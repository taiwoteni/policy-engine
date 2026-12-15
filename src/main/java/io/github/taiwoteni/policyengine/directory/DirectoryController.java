package io.github.taiwoteni.policyengine.directory;

import io.github.taiwoteni.policyengine.api.Caller;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

/** Roles, users and resources. PUT creates or replaces; every write is audited. */
@RestController
@RequestMapping("/api")
class DirectoryController {

    record PutRole(String description) {}

    record PutUser(List<String> roles, JsonNode attributes) {}

    record PutResource(JsonNode attributes) {}

    private final DirectoryService directory;

    DirectoryController(DirectoryService directory) {
        this.directory = directory;
    }

    @PutMapping("/roles/{name}")
    DirectoryService.Role putRole(
            @RequestAttribute(Caller.ATTRIBUTE) Caller caller,
            @PathVariable String name,
            @RequestBody(required = false) PutRole body) {
        return directory.putRole(caller, name, body == null ? "" : body.description());
    }

    @GetMapping("/roles")
    List<DirectoryService.Role> roles(@RequestAttribute(Caller.ATTRIBUTE) Caller caller) {
        return directory.roles(caller.tenant());
    }

    @PutMapping("/users/{id}")
    DirectoryService.User putUser(
            @RequestAttribute(Caller.ATTRIBUTE) Caller caller, @PathVariable String id, @RequestBody PutUser body) {
        return directory.putUser(caller, id, body.roles(), body.attributes());
    }

    @GetMapping("/users/{id}")
    DirectoryService.User user(@RequestAttribute(Caller.ATTRIBUTE) Caller caller, @PathVariable String id) {
        return directory.user(caller.tenant(), id);
    }

    @PutMapping("/resources/{type}/{id}")
    DirectoryService.Resource putResource(
            @RequestAttribute(Caller.ATTRIBUTE) Caller caller,
            @PathVariable String type,
            @PathVariable String id,
            @RequestBody PutResource body) {
        return directory.putResource(caller, type, id, body.attributes());
    }

    @GetMapping("/resources/{type}/{id}")
    DirectoryService.Resource resource(
            @RequestAttribute(Caller.ATTRIBUTE) Caller caller, @PathVariable String type, @PathVariable String id) {
        return directory.resource(caller.tenant(), type, id);
    }
}
