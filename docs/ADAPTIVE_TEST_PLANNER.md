# Evidence-Driven Adaptive Test Planning

## Purpose

The adaptive test planner converts the sanitized application graph and the tenant's prior assessment memory into a deterministic, ranked review plan. It is a recommendation engine, not an exploit runner.

The planner is invoked after crawler and application-surface discovery, before phase-four active modules are scheduled. It records its output under `results.site_intelligence.adaptive_test_plan`, and the site-map page displays the bounded, sanitized plan from the latest completed scan owned by the requesting user. The plan is also consumed by the adaptive behavior module as an asset-level ordering signal; this is a separate execution boundary from planning itself.

## Evidence inputs

The planner correlates:

- In-scope routes, API endpoints, RPC endpoints, WebSocket endpoints, and event streams.
- Form models and input-field relationships.
- Workflow definitions, ordered steps, test-case targets, and declared business invariants.
- GraphQL root operations, distinguishing Query from Mutation and Subscription.
- Passive browser observations such as page-to-endpoint associations, response variation, and observed request order.
- Prior finding memory, including whether a candidate or confirmed finding is due for revalidation.
- Prior asset fingerprints, to identify new or structurally changed assets.

The planner follows typed graph relationships. It does not connect unrelated nodes through broad site or host containment edges.

## Decision states

Each recommendation is assigned one of three decisions:

- `read_only_candidate`: the available evidence supports a read-only assessment candidate and the route is not classified as sensitive.
- `requires_operator_approval`: the operation is state-changing, the method or read-only semantics are unknown, the route is high-risk or critical, or the operation is a GraphQL mutation/subscription.
- `passive_review`: the available data supports inventory or passive analysis only.

Every task contains its target asset, evidence relations, priority components, reasons, and approval reasons. A score is a prioritization aid, not a probability of exploitation or proof of a vulnerability.

## Execution boundary

The planner itself:

- Sends zero network requests.
- Generates no payloads.
- Replays no browser workflow.
- Attempts no state changes.
- Does not auto-enable modules.

Only tasks classified as `read_only_candidate` contribute to phase-four module ordering, and the planner can reorder only modules already selected or enabled by existing orchestration policy. In addition, `AdaptiveBehaviorModule` matches eligible tasks against discovered input points by exact scheme, host, effective port, HTTP method, and route path. Stable path-template segments such as `/catalog/{id}` match one concrete path segment. Matching points are moved earlier in the module's existing bounded queue according to the plan score. Query strings do not participate in route identity.

This integration is deliberately an ordering mechanism, not arbitrary task execution. It does not synthesize a new module call for every recommendation, widen the discovered input set, execute GraphQL mutations, or bypass the module's own read-only POST contract, sensitive-input filter, critical-route policy, scan budget, or network scope. Tasks that require approval, passive review, have no matching input point, or target another module remain recommendations only. The module summary records eligible task counts, matching/selected/tested point counts, and whether plan-based ordering occurred; reasoning traces retain only bounded task IDs, review families, and the score—not input values.

Approval-required tasks remain visible in the plan but cannot promote an active module.

The existing critical-route authorization workflow remains authoritative. It requires an explicit operator acknowledgement and a separate child scan bounded to the exact inventoried route, source scan, and asset. The shared critical-route policy is applied to adaptive probes in SQL injection, XSS, SSRF, SSTI, command injection, NoSQL, LFI, open redirect, access-control comparison, GraphQL, and forged JWT replay. Local-only JWT signature verification is not blocked because it sends no request.

## Fingerprints and scope

The application graph exposes a scope fingerprint derived from the explicitly allowed hosts and ports. Structural topology fingerprints remain separate from volatile browser-observation fingerprints so that request ordering or transient response differences do not invalidate the site-level module memory.

The planner accepts only a complete graph. Incomplete graph construction yields an empty plan with status `incomplete_graph`; it never treats an incomplete inventory as permission to suppress tests.

## Persistence and presentation

The plan is stored with the completed scan result, not merged into the stable structural graph. The site-map route retrieves it through the profile's latest completed scan only after confirming that the scan belongs to the same owner as the profile. The UI provides live search and decision/priority filters, the actual task execution ledger, and sanitized runtime counters from the latest completed scan. The ledger distinguishes no matching input, queued-but-not-selected, assessed without a reproducible anomaly, reproducible behavioral anomaly, and inconclusive/partial assessments.



## OWASP local-lab integration

The production-stack CI workflow starts the official `bkimminich/juice-shop` and `webgoat/webgoat` containers inside the disposable RQ worker's private network namespace. The integration harness targets only `127.0.0.1` on the two mapped application ports. It runs the crawler, unified application-surface mapper, passive response observers, and a test-only read-only detector. It then asserts the full Discovery → Application Graph → Detection → Correlation → Verification ledger, source-module attribution, route linkage, and evidence-integrity result. No lesson submission, login mutation, purchase, transfer, destructive payload, or exploit attempt is used.

The verification stage in this integration is deliberately an evidence-integrity check. It must not be presented as a successful active re-test of a vulnerability. Future active verification adapters must be separately implemented, bound to the originating module and exact asset, and retain their own scope, request-budget, read-only and explicit-approval gates.

## Detection-result reuse safety

Recent module execution metadata is retained as a site-memory and prioritization hint, but it does not suppress a scheduled detection module. The earlier module-status cache could mark a detector as reused without replaying that detector's prior findings and evidence into the new scan report. That could make a repeat assessment omit an existing finding even though the detector did not run. Until per-module finding snapshots, provenance, and report replay are implemented and verified, all scheduled phase-four detection modules run on every scan. An unchanged graph may still improve task ordering and identify recent prior assessments, but it is not proof that the application's security state is unchanged.

## Per-task execution and feedback memory

The adaptive behavior module creates one bounded record per eligible plan task and matched input asset. It records matched/selected/tested point counts, request counts, the target asset fingerprint, and hashed input-point identities. It does not store parameter names, submitted values, payloads, cookies, or request/response bodies. A task is marked `assessed_no_anomaly` only when every selected matching point completes the bounded differential check without a reproducible response anomaly. Queue membership, skipped requests, unmatched routes, and unstable baselines are never recorded as a clean result.

On completed scans, task outcomes are persisted in the existing tenant-scoped `SiteTestMemory` store using `memory_type=adaptive_task`; no schema migration is required. The planner defers a task only when its previous state is `assessed_no_anomaly`, both the target asset fingerprint and the task evidence fingerprint are unchanged, and its review deadline has not expired. Deferred tasks are also removed from the adaptive module's executable point queue; the point is retained only when another non-deferred AdaptiveBehavior task independently matches it. Deferred points do not consume the module's point limit or request budget, and their count is reported separately. The task evidence fingerprint includes linked form/input-field identities and relevant workflow, invariant, operation, and response-variation relationships, so a newly discovered input or changed workflow requeues the task even when the route URL remains the same. The clean-result review window grows from 24 hours to 72 hours, 7 days, then 14 days after consecutive clean revalidations. A reproducible behavioral anomaly is scheduled for earlier revalidation (12 hours) and receives a priority boost. An inconclusive, blocked, unmatched, or partially assessed task is never treated as clean and is not suppressed by this backoff.

This is task-level execution for the existing `AdaptiveBehaviorModule` family, not a universal dispatcher for all planner families. Other task families remain routed to their existing module implementations and safety gates until those modules gain equivalent task-level adapters. Runtime counters and task ledgers are exposed only from the profile owner's latest completed scan, through an allow-listed serializer.

Raw request bodies, payload values, cookies, credentials, and response bodies are not added to the plan.
