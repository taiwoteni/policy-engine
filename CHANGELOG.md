# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- Tenants with hashed API keys, and an admin API to create them.
- Tenant isolation in the application, and again in PostgreSQL row-level security (forced, for a role the app switches to per transaction).
- A directory of roles, users (roles and attributes) and resources (attributes).
- Policies as JSON statements: wildcard actions and resources, optional roles, and conditions (`all`, `any`, `not`, `has`, comparisons, `in`) over principal, resource and context attributes. Invalid policies are refused with every problem and its path.
- One decision function. Deny overrides, conditions fail closed, and each decision names the statement that decided it, with every match and error.
- `POST /api/decisions`, with each decision written to the audit log in the same transaction. `POST /api/simulations` tries the stored policies or a draft set.
- Decision and policy-set caches keyed by the tenant's policy version. Decisions read the version under a share lock, so they never mix two versions.
- A per-tenant, append-only SHA-256 audit chain, appended in one SQL statement. Database triggers refuse updates, deletes and truncation.
- Ed25519 checkpoints of each chain head, on a schedule and on demand, with a key kept outside the database.
- A verifier at `GET /api/audit/verification` and as the `verify-audit` command. It reports the first broken entry, and how many entries no checkpoint covers yet.
- `make demo`: a tamper demo that edits and then rewrites the log as the database superuser. It runs in CI.
- `make bench`: the decision function, HTTP decisions with auditing, and verification of 100,000 entries.
- Five decision records, a threat model, failure modes, and a case study.

[Unreleased]: https://github.com/taiwoteni/policy-engine/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/taiwoteni/policy-engine/releases/tag/v0.1.0
