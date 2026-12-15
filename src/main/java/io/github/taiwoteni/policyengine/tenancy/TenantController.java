package io.github.taiwoteni.policyengine.tenancy;

import java.net.URI;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Operator endpoints, behind the admin key. */
@RestController
@RequestMapping("/admin/tenants")
class TenantController {

    record CreateTenant(String name) {}

    private final TenantService tenants;

    TenantController(TenantService tenants) {
        this.tenants = tenants;
    }

    @PostMapping
    ResponseEntity<TenantService.CreatedTenant> create(@RequestBody CreateTenant request) {
        TenantService.CreatedTenant created = tenants.create(request.name());
        return ResponseEntity.created(URI.create("/admin/tenants/" + created.id()))
                .body(created);
    }

    @GetMapping
    List<TenantService.TenantSummary> list() {
        return tenants.list();
    }
}
