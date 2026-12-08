# Adaptive Behavioral Discovery

## Purpose

The scanner retains specialist checks for known weakness classes, but now also runs a complementary discovery pass that does not require a vulnerability catalogue, CWE mapping, or predefined exploit payloads. It compares how an in-scope application behaves when an observed input is varied.

The output is deliberately called an **unclassified behavior anomaly candidate**. A changed response is evidence of input-dependent behavior, not proof that the behavior is exploitable or security-relevant.

## Runtime method

1. Collect input points from discovered query strings, HTML forms, and typed API operations.
2. Generate up to three bounded probes per input from its observed type and declared constraints. Probe selection is adaptive: later probes are re-ordered using the previous response differential.
3. Replay the baseline twice. The second response estimates natural response variance.
4. Compare probe responses across status, redirect target, content type, JSON structure, normalized body similarity, and response size.
5. Emit an informational candidate only when the measured difference exceeds the baseline-noise threshold.

This is response-behavior analysis, not a general-purpose proof engine. It can surface behavior that no existing signature names, but cannot infer security impact from a response difference alone.

## Safety and limits

- Automatic discovery is enabled by default when a scan has selected modules. Set adaptive_discovery to false to disable it.
- GET, HEAD, and OPTIONS are supported by the read-only behavioral pass.
- POST is considered only when discovery metadata explicitly marks the operation read-only (read_only, x-read-only, or operation type query/read); route names such as search or preview are never sufficient evidence by themselves.
- POST requests to high-risk paths or parameters, and operations marked mutation/subscription/write/stateful/action, are always rejected. PUT, PATCH, and DELETE are not enabled by this module.
- Cookie inputs and parameter names that indicate credentials, secrets, tokens, and session state are skipped.
- The module considers at most 20 input points, up to 3 probes per point, and 120 total requests per scan. Baseline, control, probe, confirmation, and restore requests all consume this shared request budget.
- Every request uses the scanner's central scope, egress, rate, timeout, and network-operation controls.
- Response bodies are not copied into findings. Findings store bounded metadata and response digests.

## Critical-route inventory and test policy

Routes are not discarded because they look sensitive. The site graph keeps them and marks categories such as identity/access control, financial/payment operations, and sensitive-data export or download. The inventory also records the observed HTTP method where available, the reason signals, and the active-test policy.

Critical routes are highlighted in the application map and can be filtered independently. Their presence is an assessment priority, not proof of a vulnerability. By default, sensitive business operations require operator review and a deliberately selected non-destructive assessment profile. Route names alone never authorize POST replay. Endpoints that can create, delete, transfer, purchase, approve, or change permissions are not automatically mutated. Safe checks may still use read-only operation metadata, passive response headers, authentication-state comparisons, and explicitly authorized role test accounts.

## Evidence interpretation

Each candidate contains the baseline and probe status, body lengths and digests, changed response features, the measured baseline noise, the anomaly score, and the minimum threshold used. Findings have informational severity and low confidence because the scanner has not demonstrated a security impact. They must not be counted as confirmed vulnerabilities without manual or higher-order validation.

## Known limitations

Unusual behavior that is stable across probes may remain undiscovered. Dynamic front ends, rate limiting, anti-automation controls, personalized responses, and highly stateful workflows can produce noise. Complex objects and file inputs are not mutated. The first release focuses on bounded request/response differentials; future work can add browser-side state transitions, multi-step workflow inference, and feedback-driven probe selection.


## Browser-derived discovery (second increment)

When dynamic analysis is enabled, the Selenium crawler now records in-scope XHR/Fetch request and response metadata rather than retaining only the endpoint URL. Safe metadata includes method, initiator type, content type, response status and response MIME type. Request bodies are not copied wholesale into the observation log.

For JSON and URL-encoded request bodies, bounded primitive fields are converted into typed input points. Bodies containing field names associated with credentials, tokens, session state, or authentication challenges are excluded from this generic replay path. Multipart, file, XML, binary, and opaque bodies remain unmodified and are not guessed.

The crawler also takes read-only DOM structure snapshots before and after its existing scroll pass. It records changed structural features and a digest of visible text, not the page text or input values. It does not click controls, submit forms, or trigger purchase/delete/transfer actions.

These browser-derived fields flow into the same adaptive behavioral module. Stateful methods remain skipped unless the operator explicitly enables them; observations themselves are passive. Probe values in findings are represented by type, byte length, and SHA-256 digest, not echoed from application data.


## Multi-step browser workflow reconstruction (third increment)

The scanner now correlates CDP request, response, loading-finished, and loading-failed events across performance-log drains. Each observation records a bounded sequence index, source document, frame/loader context, initiator type, endpoint, method, response status, and completion/failure state. Redirect hops are retained as distinct ordered observations.

A Phase 5 analysis module groups observations into document-scoped flows, constructs endpoint inventories and observed-order edges, maps DOM structural transitions to page routes, and inventories state-changing endpoints. Edges are labelled **observed order only**; concurrent XHR/Fetch operations and asynchronous execution mean order does not prove a causal dependency.

This phase is passive: it issues no requests, submits no forms, and never invokes POST/PUT/PATCH/DELETE. Response-status variation is reported as a review clue, not a vulnerability finding. State-changing endpoints are inventoried for an explicitly authorized workflow test phase.

Browser request bodies required by the earlier adaptive pass are kept in worker memory, separate from persisted scan results. The final workflow phase clears that transient store before the final result snapshot. Persisted browser forms contain field names/types and route metadata only; sensitive query values are redacted, authentication-like request bodies are excluded, and report evidence stores no raw browser body values.


## Cross-page browser session journeys (fourth increment)

A per-scan browser-session identifier now scopes page-navigation and network observations. The crawler records main-frame document navigations and same-document route changes from Chrome DevTools Protocol page events. URLs are normalized and sensitive query values are redacted before they are added to report context.

The workflow phase connects navigation events across document loader changes within the same browser session and frame. It associates XHR/Fetch observations with a page load using the matching loader ID, then summarizes the APIs and state-changing methods observed during that load. Separate browser session IDs are never merged.

This phase is passive. It does not replay page actions, execute form submissions, or infer that one request caused another. The resulting journey graph is descriptive evidence for an explicitly authorized, separate state-transition test phase. Transient request bodies are also cleared from the engine on every finalization path, including abort and failure.
