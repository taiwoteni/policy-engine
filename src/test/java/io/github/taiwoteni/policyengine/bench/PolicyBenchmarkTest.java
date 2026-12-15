package io.github.taiwoteni.policyengine.bench;

import static io.github.taiwoteni.policyengine.policy.PolicyParserTest.json;
import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import io.github.taiwoteni.policyengine.TestcontainersConfiguration;
import io.github.taiwoteni.policyengine.audit.AuditLog;
import io.github.taiwoteni.policyengine.audit.AuditVerifier;
import io.github.taiwoteni.policyengine.audit.Checkpoints;
import io.github.taiwoteni.policyengine.audit.SigningKeys;
import io.github.taiwoteni.policyengine.audit.VerificationReport;
import io.github.taiwoteni.policyengine.decision.Decision;
import io.github.taiwoteni.policyengine.decision.DecisionInput;
import io.github.taiwoteni.policyengine.decision.PolicyEngine;
import io.github.taiwoteni.policyengine.decision.PolicySet;
import io.github.taiwoteni.policyengine.policy.PolicyParser;
import io.github.taiwoteni.policyengine.policy.Statement;
import io.github.taiwoteni.policyengine.tenancy.TenantScope;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The numbers in the README. Run with {@code make bench}; results go to {@code target/bench-result.md}.
 *
 * <ol>
 *   <li>The decision function alone: one thread, 100 statements, no I/O.
 *   <li>Decisions over HTTP, each one written to the audit log: repeated requests (cache hits) and unique ones
 *       (misses), for one tenant and spread over four.
 *   <li>The verifier walking a 100,000-entry chain.
 * </ol>
 */
@Tag("bench")
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"policy.admin-key=" + PolicyBenchmarkTest.ADMIN_KEY, "audit.checkpoint-interval=PT1H"})
@Import(TestcontainersConfiguration.class)
class PolicyBenchmarkTest {

    static final String ADMIN_KEY = "bench-admin-key";

    private static final int ENGINE_WARMUP = 200_000;
    private static final int ENGINE_RUNS = Integer.getInteger("bench.engine", 1_000_000);
    private static final int HTTP_DECISIONS = Integer.getInteger("bench.decisions", 20_000);
    private static final int THREADS = Integer.getInteger("bench.threads", 32);
    private static final int CHAIN_LENGTH = Integer.getInteger("bench.chain", 100_000);

    @DynamicPropertySource
    static void signingKey(DynamicPropertyRegistry registry) {
        registry.add("audit.signing-key", () -> SigningKeys.generateEncoded()[0]);
    }

    @Autowired
    Environment environment;

    @Autowired
    TenantScope scope;

    @Autowired
    AuditLog audit;

    @Autowired
    Checkpoints checkpoints;

    @Autowired
    AuditVerifier verifier;

    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @Test
    void benchmark() throws Exception {
        StringBuilder report = new StringBuilder("# Benchmark\n\n");
        report.append(String.format(
                Locale.ROOT,
                "%s, %d CPUs, Java %s, PostgreSQL 18 in a container.%n%n",
                System.getProperty("os.name") + " " + System.getProperty("os.arch"),
                Runtime.getRuntime().availableProcessors(),
                Runtime.version()));

        report.append("## Decision function, in process\n\n");
        report.append(engine()).append("\n\n");

        report.append("## Decisions over HTTP, each written to the audit log\n\n");
        report.append("| Requests | Tenants | Threads | Decisions/s | p50 ms | p95 ms | p99 ms |\n");
        report.append("| --- | --- | --- | --- | --- | --- | --- |\n");
        List<Tenant> four = List.of(tenant(), tenant(), tenant(), tenant());
        report.append(http("Repeated (cache hits)", four.subList(0, 1), false));
        report.append(http("Unique (cache misses)", four.subList(0, 1), true));
        report.append(http("Repeated (cache hits)", four, false));
        report.append(http("Unique (cache misses)", four, true));
        report.append("\n");

        report.append("## Verifying the audit log\n\n");
        report.append(verify()).append("\n");

        Path out = Path.of("target", "bench-result.md");
        Files.writeString(out, report);
        System.out.println(report);
    }

    private String engine() {
        List<Statement> statements = new ArrayList<>();
        for (int i = 0; i < 97; i++) {
            statements.add(PolicyParser.parse(
                    String.format(Locale.ROOT, "noise-%02d", i),
                    json("{'effect': 'allow', 'actions': ['service" + i + ":*'], 'resources': ['thing" + i
                            + "/*'], 'roles': ['role" + i + "'], 'when': {'gt': ['principal.level', " + i + "]}}")));
        }
        statements.add(PolicyParser.parse("approve-under-limit", json("""
                {'effect': 'allow', 'actions': ['invoice:approve'], 'resources': ['invoice/*'], 'roles': ['approver'],
                 'when': {'all': [{'lt': ['resource.amount', 'principal.approvalLimit']},
                                  {'eq': ['resource.region', 'principal.region']}]}}
                """)));
        statements.add(PolicyParser.parse("read-invoices", json("""
                {'effect': 'allow', 'actions': ['invoice:read'], 'resources': ['invoice/*']}
                """)));
        statements.add(PolicyParser.parse("block-flagged", json("""
                {'effect': 'deny', 'actions': ['invoice:*'], 'resources': ['invoice/*'],
                 'when': {'eq': ['resource.flagged', true]}}
                """)));
        PolicySet set = PolicySet.of(1, statements);
        DecisionInput input = new DecisionInput(
                "ada",
                Set.of("approver"),
                json("{'approvalLimit': 5000, 'region': 'lagos', 'level': 3}"),
                "invoice:approve",
                "invoice",
                "INV-1",
                json("{'amount': 4000, 'region': 'lagos', 'flagged': false}"),
                json("{}"));

        for (int i = 0; i < ENGINE_WARMUP; i++) {
            PolicyEngine.decide(set, input);
        }
        long[] nanos = new long[ENGINE_RUNS];
        long started = System.nanoTime();
        for (int i = 0; i < ENGINE_RUNS; i++) {
            long t = System.nanoTime();
            Decision d = PolicyEngine.decide(set, input);
            nanos[i] = System.nanoTime() - t;
            if (!d.allowed()) {
                throw new AssertionError("expected allow");
            }
        }
        double seconds = (System.nanoTime() - started) / 1e9;
        Arrays.sort(nanos);
        return String.format(
                Locale.ROOT,
                "%,d decisions against %d statements on one thread: **%,.0f decisions/s**, p50 %.1f µs, p95 %.1f µs,"
                        + " p99 %.1f µs.",
                ENGINE_RUNS,
                statements.size(),
                ENGINE_RUNS / seconds,
                nanos[ENGINE_RUNS / 2] / 1e3,
                nanos[(int) (ENGINE_RUNS * 0.95)] / 1e3,
                nanos[(int) (ENGINE_RUNS * 0.99)] / 1e3);
    }

    private record Tenant(UUID id, String key) {}

    private Tenant tenant() throws IOException, InterruptedException {
        String created =
                send("POST", "/admin/tenants", ADMIN_KEY, true, "{\"name\": \"bench-" + UUID.randomUUID() + "\"}");
        Tenant tenant = new Tenant(UUID.fromString(JsonPath.read(created, "$.id")), JsonPath.read(created, "$.apiKey"));
        send("PUT", "/api/roles/approver", tenant.key(), false, "{}");
        send(
                "PUT",
                "/api/users/ada",
                tenant.key(),
                false,
                "{\"roles\": [\"approver\"], \"attributes\": {\"approvalLimit\": 5000, \"region\": \"lagos\"}}");
        send(
                "PUT",
                "/api/resources/invoice/INV-1",
                tenant.key(),
                false,
                "{\"attributes\": {\"amount\": 4000, \"region\": \"lagos\"}}");
        send("PUT", "/api/policies/approve-under-limit", tenant.key(), false, """
                {"effect": "allow", "actions": ["invoice:approve"], "resources": ["invoice/*"], "roles": ["approver"],
                 "when": {"all": [{"lt": ["resource.amount", "principal.approvalLimit"]},
                                  {"eq": ["resource.region", "principal.region"]}]}}
                """);
        return tenant;
    }

    private String http(String label, List<Tenant> tenants, boolean unique) throws Exception {
        long[] millis = new long[HTTP_DECISIONS];
        AtomicInteger next = new AtomicInteger();
        CountDownLatch start = new CountDownLatch(1);
        long started;
        try (ExecutorService pool = Executors.newFixedThreadPool(THREADS)) {
            List<Future<?>> workers = new ArrayList<>();
            for (int t = 0; t < THREADS; t++) {
                workers.add(pool.submit(() -> {
                    start.await();
                    for (int i = next.getAndIncrement(); i < HTTP_DECISIONS; i = next.getAndIncrement()) {
                        Tenant tenant = tenants.get(i % tenants.size());
                        String context = unique ? ", \"context\": {\"request\": " + i + "}" : "";
                        long t0 = System.nanoTime();
                        String body = send(
                                "POST",
                                "/api/decisions",
                                tenant.key(),
                                false,
                                "{\"principal\": \"ada\", \"action\": \"invoice:approve\", \"resource\": \"invoice/INV-1\""
                                        + context + "}");
                        millis[i] = System.nanoTime() - t0;
                        if (!body.contains("\"decision\":\"allow\"")) {
                            throw new AssertionError(body);
                        }
                    }
                    return null;
                }));
            }
            started = System.nanoTime();
            start.countDown();
            for (Future<?> worker : workers) {
                worker.get();
            }
        }
        double seconds = (System.nanoTime() - started) / 1e9;
        Arrays.sort(millis);
        for (Tenant tenant : tenants) {
            assertThat(verifier.verify(tenant.id()).intact()).isTrue();
        }
        return String.format(
                Locale.ROOT,
                "| %s | %d | %d | **%,.0f** | %.1f | %.1f | %.1f |%n",
                label,
                tenants.size(),
                THREADS,
                HTTP_DECISIONS / seconds,
                millis[HTTP_DECISIONS / 2] / 1e6,
                millis[(int) (HTTP_DECISIONS * 0.95)] / 1e6,
                millis[(int) (HTTP_DECISIONS * 0.99)] / 1e6);
    }

    private String verify() throws Exception {
        Tenant tenant = tenant();
        long started = System.nanoTime();
        int batch = 1_000;
        long existing = verifier.verify(tenant.id()).headSeq();
        for (long written = existing; written < CHAIN_LENGTH; written += batch) {
            long count = Math.min(batch, CHAIN_LENGTH - written);
            scope.inTenant(tenant.id(), () -> {
                for (long i = 0; i < count; i++) {
                    audit.append(tenant.id(), "decision", "bench", Map.of("principal", "ada", "n", i));
                }
                return null;
            });
        }
        double writeSeconds = (System.nanoTime() - started) / 1e9;
        checkpoints.checkpoint(tenant.id());

        long[] runs = new long[3];
        VerificationReport report = null;
        for (int i = 0; i < runs.length; i++) {
            long t = System.nanoTime();
            report = verifier.verify(tenant.id());
            runs[i] = (System.nanoTime() - t) / 1_000_000;
            assertThat(report.intact()).isTrue();
        }
        Arrays.sort(runs);
        return String.format(
                Locale.ROOT,
                "%,d entries verified (every hash recomputed, every link and the signed checkpoint checked):"
                        + " **%,d ms** (median of 3). Writing them, one transaction per 1,000: %.1f s, %,.0f appends/s"
                        + " on one tenant.%n",
                report.entriesChecked(),
                runs[1],
                writeSeconds,
                (CHAIN_LENGTH - existing) / writeSeconds);
    }

    private String send(String method, String path, String key, boolean admin, String body)
            throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(
                        URI.create("http://localhost:" + environment.getProperty("local.server.port") + path))
                .header(admin ? "X-Admin-Key" : "X-Api-Key", key)
                .header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() >= 300) {
            throw new AssertionError(method + " " + path + " -> " + response.statusCode() + " " + response.body());
        }
        return response.body();
    }
}
