# Evidence-Driven Adaptive Test Planning

## Purpose

The adaptive test planner converts the sanitized application graph and the tenant's prior assessment memory into a deterministic, ranked review plan. It is a recommendation engine, not an exploit runner.

The planner is invoked after crawler and application-surface discovery, before phase-four active modules are scheduled. It records its output under `results.site_intelligence.adaptive_test_plan`, and the site-map page displays the bounded, sanitized plan from the latest completed scan owned by the requesting user.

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

Only tasks classified as `read_only_candidate` contribute to phase-four module ordering, and the planner can reorder only modules already selected or enabled by existing orchestration policy. Approval-required tasks remain visible in the plan but cannot promote an active module.

The existing critical-route authorization workflow remains authoritative. It requires an explicit operator acknowledgement and a separate child scan bounded to the exact inventoried route, source scan, and asset. The shared critical-route policy is applied to adaptive probes in SQL injection, XSS, SSRF, SSTI, command injection, NoSQL, LFI, open redirect, access-control comparison, GraphQL, and forged JWT replay. Local-only JWT signature verification is not blocked because it sends no request.

## Fingerprints and scope

The application graph exposes a scope fingerprint derived from the explicitly allowed hosts and ports. Structural topology fingerprints remain separate from volatile browser-observation fingerprints so that request ordering or transient response differences do not invalidate the site-level module cache.

The planner accepts only a complete graph. Incomplete graph construction yields an empty plan with status `incomplete_graph`; it never treats an incomplete inventory as permission to suppress tests.

## Persistence and presentation

The plan is stored with the completed scan result, not merged into the stable structural graph. The site-map route retrieves it through the profile's latest completed scan only after confirming that the scan belongs to the same owner as the profile. The UI displays recommendation metadata and explicitly states that no task was executed.

Raw request bodies, payload values, cookies, credentials, and response bodies are not added to the plan.
