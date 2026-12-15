package io.github.taiwoteni.policyengine.decision;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.taiwoteni.policyengine.IntegrationTest;
import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

class DecisionApiTest extends IntegrationTest {

    @Autowired
    TenantScope scope;

    @Autowired
    JdbcClient jdbc;

    @Test
    void theApprovalExampleEndToEnd() {
        Tenant tenant = createTenant();
        approvalExample(tenant);

        MvcTestResult allowed = decide(tenant, "ada", "invoice:approve", "invoice/INV-1");
        assertThat(allowed).hasStatus(HttpStatus.OK);
        assertThat(read(allowed, "$.decision").toString()).isEqualTo("allow");
        assertThat(read(allowed, "$.reason").toString()).isEqualTo("allowed");
        assertThat(read(allowed, "$.statement").toString()).isEqualTo("approve-under-limit");

        // Attributes sent with the request override the stored ones: 6,000 is over Ada's limit.
        MvcTestResult overLimit = post(tenant, "/api/decisions", """
                {'principal': 'ada', 'action': 'invoice:approve', 'resource': 'invoice/INV-1',
                 'resourceAttributes': {'amount': 6000}}
                """);
        assertThat(read(overLimit, "$.decision").toString()).isEqualTo("deny");
        assertThat(read(overLimit, "$.reason").toString()).isEqualTo("no_matching_allow");
    }

    @Test
    void repeatsAreCachedAndAChangeTakesEffectAtOnce() {
        Tenant tenant = createTenant();
        approvalExample(tenant);

        MvcTestResult first = decide(tenant, "ada", "invoice:approve", "invoice/INV-1");
        MvcTestResult second = decide(tenant, "ada", "invoice:approve", "invoice/INV-1");
        assertThat((Boolean) read(first, "$.cached")).isFalse();
        assertThat((Boolean) read(second, "$.cached")).isTrue();
        assertThat((Integer) read(second, "$.policyVersion")).isEqualTo(read(first, "$.policyVersion"));

        // A freeze lands: the very next decision sees it, with no cache to flush.
        assertThat(put(tenant, "/api/policies/freeze", """
                        {'effect': 'deny', 'actions': ['invoice:*'], 'resources': ['invoice/*']}
                        """)).hasStatus(HttpStatus.OK);
        MvcTestResult frozen = decide(tenant, "ada", "invoice:approve", "invoice/INV-1");
        assertThat(read(frozen, "$.decision").toString()).isEqualTo("deny");
        assertThat(read(frozen, "$.statement").toString()).isEqualTo("freeze");
        assertThat((Boolean) read(frozen, "$.cached")).isFalse();
        assertThat((Integer) read(frozen, "$.policyVersion")).isGreaterThan(read(second, "$.policyVersion"));

        // Lifting it, or changing the user, is just as immediate.
        assertThat(mvc.delete().uri("/api/policies/freeze").header("X-Api-Key", tenant.key()))
                .hasStatus(HttpStatus.NO_CONTENT);
        assertThat(put(tenant, "/api/users/ada", "{'roles': [], 'attributes': {}}"))
                .hasStatus(HttpStatus.OK);
        assertThat(read(decide(tenant, "ada", "invoice:approve", "invoice/INV-1"), "$.reason")
                        .toString())
                .isEqualTo("no_matching_allow");
    }

    @Test
    void anUnknownPrincipalIsDeniedAndRecorded() {
        Tenant tenant = createTenant();
        approvalExample(tenant);

        MvcTestResult result = decide(tenant, "mallory", "invoice:approve", "invoice/INV-1");

        assertThat(read(result, "$.decision").toString()).isEqualTo("deny");
        assertThat(read(result, "$.reason").toString()).isEqualTo("unknown_principal");
        int seq = read(result, "$.auditSeq");
        MvcTestResult entry = get(tenant, "/api/audit/entries?after=" + (seq - 1) + "&limit=1");
        assertThat(read(entry, "$[0].type").toString()).isEqualTo("decision");
        assertThat(read(entry, "$[0].payload.principal").toString()).isEqualTo("mallory");
    }

    @Test
    void anInvalidPolicyIsRefusedWithEveryProblem() {
        Tenant tenant = createTenant();

        MvcTestResult result = put(tenant, "/api/policies/broken", "{'effect': 'perhaps', 'actions': []}");

        assertThat(result).hasStatus(HttpStatus.UNPROCESSABLE_CONTENT);
        List<String> problems = read(result, "$.problems");
        assertThat(problems)
                .contains(
                        "/effect: must be \"allow\" or \"deny\"",
                        "/actions: must be a non-empty array of strings",
                        "/resources: must be a non-empty array of strings");
        assertThat(get(tenant, "/api/policies/broken")).hasStatus(HttpStatus.NOT_FOUND);
    }

    @Test
    void malformedRequestsAreRejected() {
        Tenant tenant = createTenant();

        assertThat(decide(tenant, "ada", "invoice:approve", "INV-1")).hasStatus(HttpStatus.BAD_REQUEST);
        assertThat(decide(tenant, "ada", "invoice:*", "invoice/INV-1")).hasStatus(HttpStatus.BAD_REQUEST);
        assertThat(put(tenant, "/api/users/ada", "{'roles': ['ghost'], 'attributes': {}}"))
                .hasStatus(HttpStatus.UNPROCESSABLE_CONTENT);
        assertThat(put(tenant, "/api/users/ada", "{'attributes': [1, 2]}")).hasStatus(HttpStatus.BAD_REQUEST);
    }

    @Test
    void checkpointsAndTheSigningKeyAreReadable() {
        Tenant tenant = createTenant();
        approvalExample(tenant);

        assertThat(post(tenant, "/api/audit/checkpoints", "{}")).hasStatus(HttpStatus.CREATED);
        assertThat(post(tenant, "/api/audit/checkpoints", "{}")).hasStatus(HttpStatus.NO_CONTENT);
        MvcTestResult list = get(tenant, "/api/audit/checkpoints");
        assertThat((Integer) read(list, "$[0].seq")).isEqualTo(5);
        MvcTestResult key = get(tenant, "/api/audit/public-key");
        assertThat(read(key, "$.keyId").toString()).isEqualTo(read(list, "$[0].keyId"));
        assertThat(read(key, "$.algorithm").toString()).isEqualTo("Ed25519");

        MvcTestResult tenants =
                mvc.get().uri("/admin/tenants").header("X-Admin-Key", ADMIN_KEY).exchange();
        assertThat(body(tenants)).contains(tenant.id().toString());
        assertThat(body(tenants)).doesNotContain("apiKey");
    }

    @Test
    void everyApiCallNeedsAValidKey() {
        assertThat(mvc.get().uri("/api/policies")).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(mvc.get().uri("/api/policies").header("X-Api-Key", "pe_not-a-real-key"))
                .hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(mvc.get()
                        .uri("/admin/tenants")
                        .header("X-Api-Key", createTenant().key()))
                .hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(mvc.get().uri("/actuator/health")).hasStatus(HttpStatus.OK);
    }

    @Test
    void simulationShowsWhatAUserCouldDoWithoutChangingAnything() {
        Tenant tenant = createTenant();
        approvalExample(tenant);
        assertThat(put(tenant, "/api/policies/read-invoices", """
                        {'effect': 'allow', 'actions': ['invoice:read'], 'resources': ['invoice/*']}
                        """)).hasStatus(HttpStatus.OK);
        int seqBefore = read(get(tenant, "/api/audit/verification"), "$.headSeq");

        MvcTestResult current = post(tenant, "/api/simulations", "{'principal': 'ada', 'resource': 'invoice/INV-1'}");
        assertThat(current).hasStatus(HttpStatus.OK);
        assertThat(read(current, "$.results[*].action").toString()).isEqualTo("[\"invoice:approve\",\"invoice:read\"]");
        assertThat(read(current, "$.results[*].decision").toString()).isEqualTo("[\"allow\",\"allow\"]");

        // Try a draft that freezes approvals, before saving it anywhere.
        MvcTestResult draft = post(tenant, "/api/simulations", """
                {'principal': 'ada', 'resource': 'invoice/INV-1', 'actions': ['invoice:approve', 'invoice:read'],
                 'policies': [
                   {'id': 'read-invoices', 'effect': 'allow', 'actions': ['invoice:*'], 'resources': ['invoice/*']},
                   {'id': 'freeze', 'effect': 'deny', 'actions': ['invoice:approve'], 'resources': ['*']}]}
                """);
        assertThat((Boolean) read(draft, "$.draft")).isTrue();
        assertThat(read(draft, "$.results[*].decision").toString()).isEqualTo("[\"deny\",\"allow\"]");

        assertThat((Integer) read(get(tenant, "/api/audit/verification"), "$.headSeq"))
                .isEqualTo(seqBefore);
    }

    @Test
    void aDecisionWaitsForAChangeInFlightAndThenSeesAllOfIt() throws Exception {
        Tenant tenant = createTenant();
        approvalExample(tenant);
        int before = read(decide(tenant, "ada", "invoice:approve", "invoice/INV-1"), "$.policyVersion");

        CountDownLatch changed = new CountDownLatch(1);
        CountDownLatch commit = new CountDownLatch(1);
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            // A policy change, made and not yet committed: the allow is gone and the version has moved.
            Future<?> change = pool.submit(() -> scope.inTenant(tenant.id(), () -> {
                jdbc.sql("delete from policies where id = 'approve-under-limit'")
                        .update();
                scope.bumpPolicyVersion(tenant.id());
                changed.countDown();
                await(commit);
                return null;
            }));
            assertThat(changed.await(10, TimeUnit.SECONDS)).isTrue();

            Future<MvcTestResult> decision =
                    pool.submit(() -> decide(tenant, "ada", "invoice:approve", "invoice/INV-1"));
            assertThat(waitsAtLeast(decision, 300)).isTrue();

            commit.countDown();
            change.get(10, TimeUnit.SECONDS);
            MvcTestResult result = decision.get(10, TimeUnit.SECONDS);
            assertThat(read(result, "$.decision").toString()).isEqualTo("deny");
            assertThat(read(result, "$.reason").toString()).isEqualTo("no_matching_allow");
            assertThat((Integer) read(result, "$.policyVersion")).isEqualTo(before + 1);
        }
    }

    private static boolean waitsAtLeast(Future<?> future, long millis) throws Exception {
        try {
            future.get(millis, TimeUnit.MILLISECONDS);
            return false;
        } catch (TimeoutException expected) {
            return true;
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("test timed out");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
