# syntax=docker/dockerfile:1

# Build stage: compile and unpack the jar into layers so dependency layers cache well.
FROM eclipse-temurin:25.0.5.1_2-jdk-noble AS build
WORKDIR /src
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q dependency:go-offline
COPY src/ src/
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q package \
        -DskipTests -Dspotless.check.skip=true -Dspotbugs.skip=true -Djacoco.skip=true \
 && java -Djarmode=tools -jar target/*.jar extract --layers --launcher --destination target/extracted

# Runtime stage: JRE only, non-root user.
FROM eclipse-temurin:25.0.5.1_2-jre-noble
WORKDIR /app
RUN groupadd --system app && useradd --system --gid app --no-create-home app \
 && mkdir -p /var/lib/policy-engine && chown app:app /var/lib/policy-engine
# The audit signing key lives here (a volume in Compose), created on first start if missing.
ENV AUDIT_SIGNING_KEY_FILE=/var/lib/policy-engine/audit-signing-key
COPY --from=build /src/target/extracted/dependencies/ ./
COPY --from=build /src/target/extracted/spring-boot-loader/ ./
COPY --from=build /src/target/extracted/snapshot-dependencies/ ./
COPY --from=build /src/target/extracted/application/ ./
USER app
EXPOSE 8080
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
