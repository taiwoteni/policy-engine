package io.github.taiwoteni.policyengine.tenancy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.taiwoteni.policyengine.IntegrationTest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;

/**
 * Isolation is enforced twice, and each layer is tested on its own: the API never reaches across tenants, and
 * the database refuses to even when the application's own query forgets its filter.
 */
class TenantIsolationTest extends IntegrationTest {

    @Autowired
    TenantScope scope;

    @Test
    void oneTenantsKeyCannotReachAnothersData() {
        Tenant a = createTenant();
        Tenant b = createTenant();
        approvalExample(a);

        assertThat(get(b, "/api/policies/approve-under-limit")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(b, "/api/users/ada")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(get(b, "/api/resources/invoice/INV-1")).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(body(get(b, "/api/policies"))).isEqualTo("[]");
        // B asking about A's user gets B's answer: B has never heard of Ada.
        assertThat(read(decide(b, "ada", "invoice:approve", "invoice/INV-1"), "$.reason")
                        .toString())
                .isEqualTo("unknown_principal");
        // B's audit log holds only B's own history: its creation and that one decision. None of A's changes.
        assertThat(read(get(b, "/api/audit/entries"), "$[*].type").toString())
                .isEqualTo("[\"tenant.created\",\"decision\"]");
    }

    @Test
    void rowLevelSecurityCatchesAQueryThatForgetsItsTenantFilter() {
        Tenant a = createTenant();
        Tenant b = createTenant();
        approvalExample(a);
        approvalExample(b);

        // Deliberately unfiltered: no "where tenant_id = ...". Row-level security adds it.
        List<UUID> seen = scope.readInTenant(
                a.id(),
                () -> jdbc.sql("select distinct tenant_id from users")
                        .query(UUID.class)
                        .list());

        assertThat(seen).containsExactly(a.id());
    }

    @Test
    void withNoTenantInScopeTheAppRoleSeesNothing() {
        Tenant a = createTenant();
        approvalExample(a);

        long visible = scope.readInTenant(a.id(), () -> {
            // Clear the tenant but keep the app role: fail closed, not open.
            jdbc.sql("select set_config('app.tenant_id', '', true)").query().singleRow();
            return jdbc.sql("select count(*) from policies").query(Long.class).single();
        });

        assertThat(visible).isZero();
    }

    @Test
    void theDatabaseRefusesToWriteIntoAnotherTenant() {
        Tenant a = createTenant();
        Tenant b = createTenant();

        assertThatThrownBy(() -> scope.inTenant(
                        a.id(),
                        () -> jdbc.sql("insert into roles (tenant_id, name) values (:other, 'intruder')")
                                .param("other", b.id())
                                .update()))
                .isInstanceOf(DataAccessException.class)
                .rootCause()
                .hasMessageContaining("row-level security");
    }

    @Test
    void theAppRoleCanNeitherEditNorDeleteAuditEntries() {
        Tenant a = createTenant();

        assertThatThrownBy(() -> scope.inTenant(
                        a.id(),
                        () -> jdbc.sql("update audit_entries set actor = 'someone else'")
                                .update()))
                .rootCause()
                .hasMessageContaining("permission denied");
        assertThatThrownBy(() -> scope.inTenant(
                        a.id(), () -> jdbc.sql("delete from audit_entries").update()))
                .rootCause()
                .hasMessageContaining("permission denied");
    }
}
