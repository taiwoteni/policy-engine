package io.github.taiwoteni.policyengine;

import io.github.taiwoteni.policyengine.audit.VerifyAuditCommand;
import java.util.Arrays;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class Application {

    /**
     * Starts the service, or with {@code verify-audit} runs the audit verifier once without a web server and
     * exits with its result.
     */
    public static void main(String[] args) {
        if (Arrays.asList(args).contains(VerifyAuditCommand.COMMAND)) {
            SpringApplication app = new SpringApplication(Application.class);
            app.setWebApplicationType(WebApplicationType.NONE);
            System.exit(SpringApplication.exit(app.run(args)));
        }
        SpringApplication.run(Application.class, args);
    }
}
