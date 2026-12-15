package io.github.taiwoteni.policyengine;

import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import io.github.taiwoteni.policyengine.audit.SigningKeys;
import java.io.UnsupportedEncodingException;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/**
 * Base for integration tests: the whole app against a real PostgreSQL in a container. Subclasses share one
 * context and one database. The audit log is append-only, so tests never clean up: each creates its own tenants
 * and asserts only on those.
 *
 * <p>{@link #jdbc} connects as the container's superuser, which bypasses row-level security and can disable
 * triggers. Tests use it to play the attacker with database write access.
 */
@SpringBootTest(
        properties = {
            "policy.admin-key=" + IntegrationTest.ADMIN_KEY,
            // Checkpoints are taken explicitly in tests, never by the schedule.
            "audit.checkpoint-interval=PT1H"
        })
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
public abstract class IntegrationTest {

    public static final String ADMIN_KEY = "test-admin-key";
    private static final String SIGNING_KEY = SigningKeys.generateEncoded()[0];

    @DynamicPropertySource
    static void signingKey(DynamicPropertyRegistry registry) {
        registry.add("audit.signing-key", () -> SIGNING_KEY);
    }

    @Autowired
    protected MockMvcTester mvc;

    @Autowired
    protected JdbcClient jdbc;

    /** A tenant and the API key that acts as it. */
    public record Tenant(UUID id, String key) {}

    protected Tenant createTenant() {
        MvcTestResult result = mvc.post()
                .uri("/admin/tenants")
                .header("X-Admin-Key", ADMIN_KEY)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\": \"tenant-" + UUID.randomUUID() + "\"}")
                .exchange();
        assertThat(result).hasStatus(HttpStatus.CREATED);
        return new Tenant(UUID.fromString(read(result, "$.id")), read(result, "$.apiKey"));
    }

    protected MvcTestResult put(Tenant tenant, String uri, String json) {
        return mvc.put()
                .uri(uri)
                .header("X-Api-Key", tenant.key())
                .contentType(MediaType.APPLICATION_JSON)
                .content(quotes(json))
                .exchange();
    }

    protected MvcTestResult post(Tenant tenant, String uri, String json) {
        return mvc.post()
                .uri(uri)
                .header("X-Api-Key", tenant.key())
                .contentType(MediaType.APPLICATION_JSON)
                .content(quotes(json))
                .exchange();
    }

    protected MvcTestResult get(Tenant tenant, String uri) {
        return mvc.get().uri(uri).header("X-Api-Key", tenant.key()).exchange();
    }

    /** Sets up the README's example: an approver in Lagos with a 5,000 limit, and the policy that uses it. */
    protected void approvalExample(Tenant tenant) {
        assertThat(put(tenant, "/api/roles/approver", "{'description': 'Approves invoices'}"))
                .hasStatus(HttpStatus.OK);
        assertThat(put(
                        tenant,
                        "/api/users/ada",
                        "{'roles': ['approver'], 'attributes': {'approvalLimit': 5000, 'region': 'lagos'}}"))
                .hasStatus(HttpStatus.OK);
        assertThat(put(tenant, "/api/resources/invoice/INV-1", "{'attributes': {'amount': 4000, 'region': 'lagos'}}"))
                .hasStatus(HttpStatus.OK);
        assertThat(put(tenant, "/api/policies/approve-under-limit", """
                        {'effect': 'allow', 'actions': ['invoice:approve'], 'resources': ['invoice/*'],
                         'roles': ['approver'],
                         'when': {'all': [{'lt': ['resource.amount', 'principal.approvalLimit']},
                                          {'eq': ['resource.region', 'principal.region']}]}}
                        """)).hasStatus(HttpStatus.OK);
    }

    protected MvcTestResult decide(Tenant tenant, String principal, String action, String resource) {
        return post(
                tenant,
                "/api/decisions",
                "{'principal': '" + principal + "', 'action': '" + action + "', 'resource': '" + resource + "'}");
    }

    protected static String body(MvcTestResult result) {
        try {
            return result.getResponse().getContentAsString();
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    protected static <T> T read(MvcTestResult result, String path) {
        return JsonPath.read(body(result), path);
    }

    /** Test JSON is written with single quotes for readability. */
    private static String quotes(String json) {
        return json.replace('\'', '"');
    }
}
