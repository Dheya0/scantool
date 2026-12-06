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
- [x] Execute a non-invasive health job through the separate Compose `rq worker`; verify the worker consumes the queued job, connects to PostgreSQL (`SELECT 1`), connects to Redis, and returns a result.
- [x] Run a small authorized loopback scan through the REST API and separate `rq worker`; verify queue acceptance, authenticated live polling, actual target requests, and final report retrieval from PostgreSQL.
- [x] Test live cancellation through Web/API while the separate worker is running; prove no late requests or writes occur after finalization.
- [x] Build and start the full Docker Compose stack in CI; verify Web health, run `flask db current`, verify the RQ worker is registered in Redis, and tear down all containers/volumes.
- [x] Bind the Compose Web port to loopback and default production HTTPS enforcement on; support exactly one explicitly trusted TLS reverse-proxy hop via `ProxyFix`.
- [ ] Prove egress controls at the container/network firewall boundary, including DNS rebinding and all supported socket/browser paths.
- [ ] Configure and independently validate a real scope-enforcing browser egress proxy; the current Selenium gate trusts the operator's proxy declaration and does not itself prove proxy enforcement.
- [x] Add hard per-scan total network-operation and wall-clock budgets, plus per-service CPU/memory/PID ceilings in Compose.
- [x] Add an atomic Redis token bucket shared per tenant, target host, and scan; default 5 target operations/second with a hard operator ceiling of 20/second and a configurable burst.
- [ ] Add usage quotas and metering by organization/plan.
- [x] Measure per-job process CPU time and incremental RSS, enforce per-job ceilings with cooperative cancellation, and expose the measurements in live status and the PostgreSQL report.
- [x] Aggregate per-job CPU time and RSS across the RQ work-horse process tree, including current browser/renderer descendants; Docker cgroup limits remain the hard aggregate container backstop. RSS is summed conservatively and may count shared pages more than once.
- [x] Add bounded retry/backoff for transient Redis/PostgreSQL bootstrap faults before target execution starts; preserve encrypted options during retries and never automatically replay a scan after target execution begins.
- [x] Record terminal RQ failures in `FailedJobRegistry` and reconcile them on Web startup without discarding partial reports.
- [ ] Add operational dead-letter retention, alerting, and explicit review/requeue tooling for jobs that exhaust their bounded retries.
- [ ] Prove that cancellation of every supported module type leaves no worker making requests or writing results after finalization.
- [ ] Make the scan lifecycle and event persistence fully transactional/idempotent across PostgreSQL and Redis. Current snapshots and queue state are separate persistence operations.
- [x] Execute a real forked RQ work-horse crash after a partial PostgreSQL commit; verify Web startup marks the scan `error`, preserves findings and counters, and deletes orphaned encrypted options. Verify recovery fails closed when an existing RQ job's status cannot be read.
- [ ] Hash and rotate API keys; the current `User.api_key` storage model still needs a migration and lifecycle redesign.
- [ ] Add production log redaction and retention controls for secrets, cookies, evidence, and personal data.

### Phase 1 verification evidence

The latest verified GitHub Actions run is [run 47663460072](https://github.com/Dheya0/scantool/actions/runs/47663460072) for commit `fea723b90edbbf8eec4d73d129963832aa70d18e`. Both jobs completed successfully:

- Python 3.12 compile and application checks: passed.
- Automated regression suite: **104 passed, 0 failed** (one expected POSIX fork warning from the real RQ work-horse crash test).
- Docker Compose configuration validation: passed.
- Production Docker image build on Python 3.11, including `compileall` across scanner source: passed.
- Full Docker Compose stack: Web health, PostgreSQL migrations, Redis, and the separate RQ worker all passed.
- Production module registry inside the Python 3.11 worker: **33 modules**, including GraphQL, Deep Discovery, JWT, Request Smuggling, Cache Poisoning, and DOM XSS.
- Separate RQ worker health job: passed; the worker connected to PostgreSQL and Redis and returned its result.
- End-to-end authorized scan: submitted through `POST /api/v1/scans`, executed by the separate RQ worker against a loopback-only HTTP fixture, observed through the authenticated status endpoint, and retrieved through the PostgreSQL-backed report endpoint. Final result: `completed`, **3 network operations**, **3 requests**.
- End-to-end resource telemetry: the PostgreSQL report contained per-job process-tree CPU/RSS metrics and configured limits. The controlled smoke scan recorded **0.03 CPU seconds** and **0.12 MB incremental peak RSS**, with limits of **600 CPU seconds** and **512 MB incremental RSS**.
- Process-tree accounting: the regression suite verified aggregation across a worker, a browser process, and its renderer descendant, while excluding an unrelated sibling worker. RSS is summed conservatively and may overcount shared pages; Docker cgroup limits remain the hard container-level cap.
- End-to-end live cancellation: a second scan was aborted through the REST API while the worker was processing a deliberately slow request. The PostgreSQL-backed report finalized with `status=aborted`; the controlled target recorded **4 requests before cancellation finalization**, and its request count remained unchanged afterwards. The follow-on `/late` path was never requested.
- Worker crash recovery: a real forked RQ work-horse exited abruptly after committing a partial report. A replacement Web application detected the failed job, changed both the Scan row and report status to `error`, retained the finding, risk score, and request count, and deleted the orphaned encrypted options.
- Recovery fail-closed behavior: when RQ status inspection raised a Redis connection error, Web startup left the scan `running`, preserved its partial finding and encrypted payload, and reported a partial recovery result rather than inventing a worker failure.
- Retry policy: a real RQ job encountered a transient pre-scan Redis/bootstrap failure, was retried once under the bounded retry policy, retained its encrypted options, and then completed. Failures after scanner execution starts are not automatically replayed.

The 104-test suite covers DNS/IP pinning, host/port scope, per-port authorization, actual local HTTP transport, redirect accounting, crawler/TLS/raw-socket budget refusal, hard-capped network and duration budgets, cancellation at the central outbound-operation gate, per-job process-tree CPU/RSS sampling and enforcement, distributed token-bucket rate limits with real Redis, encrypted RQ payloads, real Redis/PostgreSQL scan-task execution through `SimpleWorker`, bounded transient bootstrap retries, real work-horse crash recovery, partial-report preservation, startup recovery fail-closed behavior, production-secret and trusted-proxy policy, account-security regressions, the direct-network-sink inventory guard, and safe scan-log rendering.

The GraphQL dynamic-import failure on the production Python 3.11 interpreter was corrected. The Docker image now compiles scanner code using Python 3.11 at build time, and the Compose smoke test asserts that every required V8 module is present in the production worker registry.

Phase 1 still remains **in progress**. Independent firewall/browser-subresource enforcement, a separately validated scope-enforcing browser egress proxy, dead-letter operations and replay tooling, cancellation proof across every supported module type, transactional consistency between PostgreSQL and Redis, usage metering, API-key hashing/rotation, and production log retention/redaction remain outstanding. The full detection benchmark and independent browser egress-proxy validation are not covered by the successful loopback smoke scans. Do not merge this branch to `main` or market it as commercially production-ready until the remaining gates pass.

## Phase 2 — Discovery and crawling

- [ ] Build a normalized URL, asset, and input-point model.
- [ ] Improve static HTML, JavaScript, sitemap, robots, and API discovery.
- [ ] Add authenticated crawling with isolated identity contexts.
- [ ] Extract query, form, JSON, XML, GraphQL, and API parameters.
- [ ] Record crawl coverage, exclusions, redirect blocks, and discovery gaps.
- [ ] Add dynamic browser discovery behind a verified, scope-enforcing egress proxy.

## Phase 3 — Detection engine

### Evidence-quality foundation implemented

- [x] Normalize numeric and named module confidence values with explicit provenance; use a conservative engine default instead of confidence inferred from finding titles.
- [x] Classify evidence by auditable structure: cross-origin matrix, differential response, response-backed probe, static source-to-sink trace, configuration observation, structured observation, or location-only evidence.
- [x] Apply transparent evidence-based confidence ceilings without silently changing a module's declared severity.
- [x] Preserve distinct corroborating observations when deduplicating the same finding; include CWE in finding identity and avoid double-counting risk.
- [x] Flag Critical/High findings whose evidence is limited or whose calibrated confidence is low.
- [x] Display calibrated confidence, evidence class, module confidence claim, and review flags in generated reports.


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
