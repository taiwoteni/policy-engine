package io.github.taiwoteni.policyengine.audit;

import io.github.taiwoteni.policyengine.tenancy.TenantService;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.stereotype.Component;

/**
 * The verifier as a command: {@code java -jar policy-engine.jar verify-audit} checks every tenant's chain, prints
 * one line per tenant and exits non-zero if any is broken. Suited to a nightly job.
 * {@code --tenant=<id>} checks one tenant.
 */
@Component
public class VerifyAuditCommand implements ApplicationRunner, ExitCodeGenerator {

    public static final String COMMAND = "verify-audit";

    private final TenantService tenants;
    private final AuditVerifier verifier;
    private final PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
    private int exitCode;

    VerifyAuditCommand(TenantService tenants, AuditVerifier verifier) {
        this.tenants = tenants;
        this.verifier = verifier;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!args.getNonOptionArgs().contains(COMMAND)) {
            return;
        }
        List<String> only = args.getOptionValues("tenant");
        List<UUID> targets = only == null
                ? tenants.ids()
                : only.stream().map(UUID::fromString).toList();
        int broken = 0;
        for (UUID tenant : targets) {
            VerificationReport report = verifier.verify(tenant);
            if (report.intact()) {
                out.printf(
                        "OK      %s  %d entries, %d checkpoints, %d after the last checkpoint, %d ms%n",
                        tenant,
                        report.entriesChecked(),
                        report.checkpointsChecked(),
                        report.unsignedEntries(),
                        report.millis());
            } else {
                broken++;
                out.printf(
                        "BROKEN  %s  %s at entry %d: %s%n",
                        tenant,
                        report.problem().kind().json(),
                        report.problem().seq(),
                        report.problem().detail());
            }
        }
        out.printf("%d of %d tenants intact%n", targets.size() - broken, targets.size());
        exitCode = broken == 0 ? 0 : 1;
    }

    @Override
    public int getExitCode() {
        return exitCode;
    }
}
