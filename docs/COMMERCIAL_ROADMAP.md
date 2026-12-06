# Ethical Scanner — Commercial Edition Roadmap

## Release strategy

Development is isolated on `release/hardening-v1`. The `main` branch remains unchanged until the phase gates are verified and reviewed.

The goal is a safe, evidence-driven web application security assessment platform. A module being present or importable is not proof that its detection works.

## Phase 0 — Baseline and engineering controls

- [x] Preserve the current `main` branch as the baseline.
- [x] Create the isolated `release/hardening-v1` branch.
- [x] Place GitHub Actions under `.github/workflows/`.
- [ ] Protect `main` and require passing checks before merge.
- [ ] Add signed versioned releases and a reproducible build/SBOM.

## Phase 1 — Core engine, scope enforcement, and durable execution

### Implemented on the hardening branch

- [x] Preserve the deployment-provided `REDIS_URL`; do not overwrite Docker/managed Redis configuration in `run.py`.
- [x] Remove automatic clicks on page controls from the dynamic crawler.
- [x] Make browser-based dynamic analysis opt-in and read-only by default.
- [x] Re-enable TLS certificate verification in the aiohttp crawler.
- [x] Validate crawler redirect destinations and disable automatic cross-host redirect following.
- [x] Add a central `NetworkScopePolicy` for host, scheme, port, DNS resolution, and IP classification.
- [x] Pin Requests/urllib3 outbound connections to a policy-validated numeric IP while preserving the original hostname for TLS/SNI.
- [x] Route aiohttp crawler DNS through a scope-validating resolver.
- [x] Route Access Control identity sessions through the scoped HTTP transport.
- [x] Route TLS certificate checks and raw Request Smuggling sockets to policy-validated numeric addresses.
- [x] Require an explicit port list and separate authorization before port scanning; every host/port pair is checked before its TCP connection.
- [x] Gate Selenium/Chrome behind an explicitly configured egress proxy declaration.
- [ ] Independently validate browser proxy enforcement and block unproxied worker egress at the container/network firewall.
- [x] Move Web UI and REST API scan submission away from Flask daemon threads to a durable Redis/RQ queue.
- [x] Encrypt scan options (including submitted account credentials) with Fernet before storing them in Redis; RQ job arguments contain only the scan ID.
- [x] Add a separate RQ worker entry point and separate binary Redis connection for RQ serialization.
- [x] Add queue-state reconciliation so web startup does not mark active durable jobs as orphaned.
- [x] Replace finalization from request/module cancellation paths with a cooperative cancellation signal and orchestration-owned finalization.
- [x] Distinguish completed, aborted, module-failed, and fatal/timeout outcomes; do not turn a fatal orchestration error into `completed`.
- [x] Add per-module state and progress events, request/blocked/error counters, and bounded live logs in Redis.
- [x] Enforce a server-capped per-scan target-network-operation budget and wall-clock budget; clamp HTTP, crawler, TLS, raw TCP, and browser-navigation timeouts to the remaining scan time.
- [x] Count automatic in-scope HTTP redirects and refuse further redirects when the operation budget is exhausted.
- [x] Apply Docker Compose CPU, memory, and PID limits to Web, Worker, PostgreSQL, and Redis services; disable the inherited Web healthcheck for the non-HTTP Worker.
- [x] Validate the Docker Compose configuration with `docker compose config --quiet` in CI.
- [x] Require a non-placeholder production Flask secret of at least 32 characters.
- [x] Require password plus current TOTP before disabling 2FA.
- [x] Use POST + CSRF for logout and require confirmed email at login.
- [x] Render target-derived scan log content with `textContent` rather than HTML injection.
- [x] Add PostgreSQL + persistent, password-protected Redis + separate web/worker Docker Compose services.
- [x] Apply Alembic migrations before the production web service starts.
- [x] Update README and environment templates for the worker-based operating model.

### Still required to close Phase 1

- [x] Add a Redis-backed RQ enqueue/cancel integration test with encrypted payload storage and scan-id-only job arguments.
- [x] Execute the real `run_scan_job` entry point using RQ `SimpleWorker` against real Redis and PostgreSQL; verify decryption, result persistence, final status, and payload cleanup.
- [x] Test orphaned-worker reconciliation against real Redis/PostgreSQL, preserving the partial report and deleting its orphaned encrypted payload.
- [ ] Run an end-to-end scan through the separate `rq worker` container and verify Web/API enqueue, live polling, cancellation, and PostgreSQL result persistence end to end.
- [x] Build and start the full Docker Compose stack in CI; verify Web health, run `flask db current`, verify the RQ worker is registered in Redis, and tear down all containers/volumes.
- [x] Bind the Compose Web port to loopback and default production HTTPS enforcement on; support exactly one explicitly trusted TLS reverse-proxy hop via `ProxyFix`.
- [ ] Prove egress controls at the container/network firewall boundary, including DNS rebinding and all supported socket/browser paths.
- [ ] Configure and independently validate a real scope-enforcing browser egress proxy; the current Selenium gate trusts the operator's proxy declaration and does not itself prove proxy enforcement.
- [x] Add hard per-scan total network-operation and wall-clock budgets, plus per-service CPU/memory/PID ceilings in Compose.
- [ ] Add token-bucket request-rate limits per target/tenant and usage quotas.
- [ ] Measure per-scan CPU and memory consumption and enforce a per-job limit inside the worker; current Compose limits are per service/container.
- [ ] Add retry/backoff/dead-letter behavior for transient queue/worker infrastructure faults.
- [ ] Prove that cancellation of every supported module type leaves no worker making requests or writing results after finalization.
- [ ] Make the scan lifecycle and event persistence fully transactional/idempotent across PostgreSQL and Redis. Current snapshots and queue state are separate persistence operations.
- [ ] Add end-to-end worker crash/restart tests to prove interrupted scans become `error` with partial results preserved and never appear completed.
- [ ] Hash and rotate API keys; the current `User.api_key` storage model still needs a migration and lifecycle redesign.
- [ ] Add production log redaction and retention controls for secrets, cookies, evidence, and personal data.

### Phase 1 verification evidence

The latest verified GitHub Actions run for commit `563e781b4957e98667489c0c70616446e3c85a6f` completed successfully on Python 3.12:

- Python compile check: passed.
- Docker Compose configuration validation: passed.
- Automated tests: **81 passed, 0 failed**.
- Flask Application Factory smoke check: passed.
- Full Docker Compose stack smoke: passed; Web service responded, database migrations were queryable, and the RQ worker was registered in Redis.

The suite covers DNS/IP pinning, host/port scope, per-port authorization, actual local HTTP transport, redirect accounting, crawler/TLS/raw-socket budget refusal, hard-capped network and duration budgets, encrypted RQ payloads, real Redis/PostgreSQL worker-task execution through `SimpleWorker`, orphan recovery, partial-report preservation, production-secret policy, account-security regressions, and safe scan-log rendering.

The RQ worker task is tested against real Redis and PostgreSQL, but it is invoked through `SimpleWorker` in CI. The full Compose services have been built and started in CI, including a separate Worker container. The smoke test verifies Worker registration, not execution of an end-to-end customer scan through that separate process. CI does not prove live network-firewall enforcement or browser subresource isolation. The full module benchmark and worker crash/restart test remain outstanding.

## Phase 2 — Discovery and crawling

- [ ] Build a normalized URL, asset, and input-point model.
- [ ] Improve static HTML, JavaScript, sitemap, robots, and API discovery.
- [ ] Add authenticated crawling with isolated identity contexts.
- [ ] Extract query, form, JSON, XML, GraphQL, and API parameters.
- [ ] Record crawl coverage, exclusions, redirect blocks, and discovery gaps.
- [ ] Add dynamic browser discovery behind a verified, scope-enforcing egress proxy.

## Phase 3 — Detection engine

- [ ] Define a common module contract and normalized finding schema.
- [ ] Separate passive, active, authenticated, intrusive, and experimental modules.
- [ ] Rework SQLi, XSS/DOM XSS, SSRF, XXE, SSTI, command injection, IDOR/BAC, JWT, GraphQL, and misconfiguration checks.
- [ ] Require reproducible evidence for confirmed findings.
- [ ] Distinguish confirmed, probable, informational, and inconclusive outcomes.
- [ ] Ensure module failures and skipped coverage are visible in reports.
- [ ] Validate modules independently against version-pinned vulnerable and clean fixtures.

## Phase 4 — Advanced security testing

- [ ] Add opt-in profiles for state-changing and high-impact checks.
- [ ] Require per-target authorization and explicit test accounts for authenticated workflows.
- [ ] Use isolated test data and cleanup/rollback procedures.
- [ ] Run race-condition, request-smuggling, cache-behavior, and business-logic checks only in controlled test environments by default.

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
- [ ] Run load, cancellation, crash-recovery, and long-duration tests.
- [ ] Lock dependencies and generate an SBOM.
- [ ] Validate container images, migrations, backups, and disaster recovery.
- [ ] Publish signed release artifacts and operator documentation.

## Release decision

Phase 1 has a substantial implementation slice and passing automated regression checks, but remains **in progress** until the end-to-end infrastructure, egress boundary, recovery, and resource-budget gates above are demonstrated. Do not merge this branch to `main` or market it as commercially production-ready until those gates pass.
