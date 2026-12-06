# Adaptive Behavioral Discovery

## Purpose

The scanner retains specialist checks for known weakness classes, but now also runs a complementary discovery pass that does not require a vulnerability catalogue, CWE mapping, or predefined exploit payloads. It compares how an in-scope application behaves when an observed input is varied.

The output is deliberately called an **unclassified behavior anomaly candidate**. A changed response is evidence of input-dependent behavior, not proof that the behavior is exploitable or security-relevant.

## Runtime method

1. Collect input points from discovered query strings, HTML forms, and typed API operations.
2. Generate at most two bounded mutations from the observed value and type: a shape-preserving text substitution, an empty boundary, a numeric neighbor/boundary, or a boolean toggle.
3. Replay the baseline twice. The second response estimates natural response variance.
4. Compare probe responses across status, redirect target, content type, JSON structure, normalized body similarity, and response size.
5. Emit an informational candidate only when the measured difference exceeds the baseline-noise threshold.

This is response-behavior analysis, not a general-purpose proof engine. It can surface behavior that no existing signature names, but cannot infer security impact from a response difference alone.

## Safety and limits

- Automatic discovery is enabled by default when a scan has selected modules. Set adaptive_discovery to false to disable it.
- GET, HEAD, and OPTIONS are the default method set.
- POST, PUT, PATCH, and DELETE are not probed by this module unless behavioral_allow_stateful_methods is explicitly enabled. The optional behavioral_allowed_methods list narrows or expands that explicit set.
- Cookie inputs and parameter names that indicate credentials, secrets, tokens, or session state are skipped.
- The module tests at most 30 input points and sends at most 120 requests per scan.
- Every request uses the scanner's central scope, egress, rate, timeout, and network-operation controls.
- Response bodies are not copied into findings. Findings store bounded metadata and response digests.

## Evidence interpretation

Each candidate contains the baseline and probe status, body lengths and digests, changed response features, the measured baseline noise, the anomaly score, and the minimum threshold used. Findings have informational severity and low confidence because the scanner has not demonstrated a security impact. They must not be counted as confirmed vulnerabilities without manual or higher-order validation.

## Known limitations

Unusual behavior that is stable across probes may remain undiscovered. Dynamic front ends, rate limiting, anti-automation controls, personalized responses, and highly stateful workflows can produce noise. Complex objects and file inputs are not mutated. The first release focuses on bounded request/response differentials; future work can add browser-side state transitions, multi-step workflow inference, and feedback-driven probe selection.
