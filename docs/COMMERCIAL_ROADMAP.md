# Ethical Scanner — Commercial Edition Roadmap

## Release strategy

Work is performed on `release/hardening-v1`. The `main` branch remains unchanged until a phase passes its acceptance tests and receives review.

The objective is a dependable, evidence-driven web application security assessment platform. A module being present or importable is not proof that its detection works.

## Phase 0 — Baseline and branch protection

- [x] Preserve the current `main` branch as the baseline.
- [x] Create `release/hardening-v1`.
- [x] Put GitHub Actions workflow under `.github/workflows/`.
- [ ] Protect `main` and require passing checks before merge.
- [ ] Add versioned release tags and a reproducible build process.

## Phase 1 — Core engine and safe execution

- [x] Preserve deployment-provided `REDIS_URL`; use localhost only as a local default.
- [x] Remove automatic clicking of page controls from the dynamic crawler.
- [x] Make Selenium-based dynamic crawling opt-in.
- [x] Re-enable TLS certificate verification in the aiohttp crawler.
- [x] Validate every crawler redirect destination against the crawler scope.
- [x] Add regression tests for crawler scope and redirect behavior.
- [ ] Centralize all network egress behind one policy enforcement layer.
- [ ] Enforce DNS/IP and port scope on every connection, including sockets, Selenium, and custom sessions.
- [ ] Replace in-process daemon scan threads with a durable worker queue.
- [ ] Implement cooperative cancellation, timeouts, retry policy, and worker recovery.
- [ ] Introduce a typed scan state machine; never mark a fatal/partial scan as completed.
- [ ] Persist scan events and result snapshots transactionally.
- [ ] Add real per-module and per-request progress events.
- [ ] Add resource budgets per scan, tenant, and worker.

### Phase 1 acceptance gates

1. No request reaches an unapproved host, IP, or port in the egress test suite.
2. The crawler does not click controls or submit forms in its default mode.
3. An out-of-scope redirect is blocked and recorded.
4. Stopping a scan halts its workers and prevents late writes after finalization.
5. Worker restart does not silently convert incomplete scans into completed scans.
6. Live status reports real completed, failed, skipped, and active module counts.
7. All automated tests and application smoke checks pass.

## Phase 2 — Discovery and crawling

- [ ] Build a normalized URL and asset model.
- [ ] Improve static HTML, JavaScript, sitemap, robots, and API discovery.
- [ ] Add safe dynamic rendering with network-level scope enforcement.
- [ ] Extract query, form, JSON, XML, GraphQL, and API parameters.
- [ ] Add authenticated crawling with isolated identity contexts.
- [ ] Record crawl coverage, exclusions, redirect blocks, and discovery gaps.

## Phase 3 — Detection engine

- [ ] Define a common module contract and result schema.
- [ ] Separate passive, active, authenticated, intrusive, and experimental modules.
- [ ] Rework SQLi, XSS/DOM XSS, SSRF, XXE, SSTI, command injection, IDOR/BAC, JWT, GraphQL, and misconfiguration checks.
- [ ] Require evidence and reproducible verification for confirmed findings.
- [ ] Distinguish confirmed, probable, informational, and inconclusive outcomes.
- [ ] Ensure module failures never disappear silently.

## Phase 4 — Advanced security testing

- [ ] Add opt-in test profiles for state-changing and high-impact checks.
- [ ] Require per-target authorization and explicit test accounts for authenticated workflows.
- [ ] Use isolated test data and cleanup/rollback procedures.
- [ ] Exercise race conditions, request smuggling, cache behavior, and business logic only in controlled test environments by default.

## Phase 5 — Reporting and risk intelligence

- [ ] Implement CVSS v4.0 scoring with vectors.
- [ ] Separate severity, confidence, exploitability, and business impact.
- [ ] Store request/response evidence with secrets and personal data redacted.
- [ ] Add SARIF, JSON, and PDF exports.
- [ ] Add finding deduplication and vulnerability lifecycle tracking.
- [ ] Compare current and previous scan results.

## Phase 6 — Commercial platform

- [ ] Add organization and tenant isolation.
- [ ] Implement RBAC and auditable administration.
- [ ] Add API key hashing, rotation, scopes, and revocation.
- [ ] Add quotas, scan concurrency limits, scheduling, and usage metering.
- [ ] Add retention policies and customer-controlled deletion.
- [ ] Add support, license, privacy, and authorization records.

## Phase 7 — QA and production release

- [ ] Maintain a version-pinned, isolated vulnerable-application benchmark suite.
- [ ] Measure precision, recall, false-positive rate, false-negative rate, and coverage per module.
- [ ] Compare against reference scanners using equivalent scope and configurations.
- [ ] Run security tests against the scanner platform itself.
- [ ] Run load, cancellation, recovery, and long-duration tests.
- [ ] Lock dependencies and generate an SBOM.
- [ ] Validate container images, migrations, backups, and disaster recovery.
- [ ] Publish signed release artifacts and operator documentation.

## Current implementation note

The Phase 1 changes already made on this branch are an initial hardening slice, not completion of Phase 1 and not a commercial release approval. The egress policy, durable worker model, authentication hardening, and full integration benchmark remain release blockers.
