# The same commands as every repo built from repo-starter, plus the audit tools.

-include .env
export

.PHONY: help up down test lint format smoke bench seed run demo verify

help: ## List the commands
	@grep -E '^[a-z]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  make %-7s %s\n", $$1, $$2}'

up: ## Build the app, start app and Postgres, wait until healthy
	docker compose up -d --build --wait

down: ## Stop the stack (data and the signing key are kept; `docker compose down -v` drops them)
	docker compose down

test: ## Unit and integration tests (Testcontainers), format, static analysis, coverage
	./mvnw -B verify

lint: ## Format check plus the Definition of Done check
	./mvnw -B -q spotless:check
	./scripts/check-dod.sh

format: ## Apply the formatter
	./mvnw -B -q spotless:apply

smoke: ## Full stack in its own Compose project: decisions, policy change, audit checks, tear down
	./scripts/smoke.sh

demo: ## Tamper with the audit log as a database superuser and watch the verifier catch it
	./scripts/tamper-demo.sh

verify: ## Verify every tenant's audit chain in the running stack (exits 1 if any is broken)
	docker compose run --rm --no-deps app verify-audit

run: ## Run locally against a throwaway Postgres container
	./mvnw spring-boot:test-run

bench: ## Decision function, HTTP decisions with auditing, and the verifier on 100,000 entries (target/bench-result.md)
	./mvnw -B test -Dgroups=bench -Dsurefire.excludedGroups= -Djacoco.skip=true

seed: ## Create a demo tenant with example data and print its API key (stack must be up)
	./scripts/seed.sh
