package io.github.taiwoteni.policyengine;

import org.springframework.boot.SpringApplication;

/** Runs the app against a throwaway PostgreSQL container: `./mvnw spring-boot:test-run`. */
public class TestApplication {

    public static void main(String[] args) {
        SpringApplication.from(Application::main)
                .with(TestcontainersConfiguration.class)
                .run(args);
    }
}
