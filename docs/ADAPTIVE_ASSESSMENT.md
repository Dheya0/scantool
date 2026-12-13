# Adaptive Assessment Memory (P3)

## Purpose

Adaptive assessment is a bounded feedback loop over the application's discovered asset graph. It uses prior scan outcomes to prioritize new or changed surfaces and avoid replaying identical read-only checks that have already completed cleanly.

It is deterministic assessment memory, not self-modifying scanner code or an unconstrained machine-learning model.

## Memory identity

An adaptive task is keyed to an application asset and test family. The saved record includes:

- Asset key and structural fingerprint.
- Relationship/evidence fingerprint for the route, form, fields, workflow, and relevant graph links.
- Input-set fingerprint.
- Hashes of individual input-point shapes that completed with no reproducible anomaly.
- Last result state, observation count, and next review time.

An individual input-point fingerprint is computed from the normalized route, method, input location, a hash of the parameter name, body kind, and a hash of the JSON path. Raw submitted values, request bodies, and response bodies are not persisted as adaptive memory.

## Reuse and invalidation rules

A prior clean result is reusable only when the asset fingerprint, structural evidence fingerprint, and current input-set fingerprint still match and its review window has not expired.

- **Unchanged and not due:** suppress the identical clean task.
- **New input point:** assess the new point; do not replay unchanged points already assessed cleanly.
- **Changed parameter, method, location, body shape, or JSON path:** the changed input point receives a new fingerprint and is assessed.
- **Changed asset or relevant graph evidence:** prior point-level clean history is invalidated for that task.
- **Review window expired:** rerun the clean points rather than extending the old result indefinitely.
- **Partial assessment:** retain hashes of points that completed cleanly, and resume with untested points on the next scan.
- **Anomaly, unstable baseline, failed request, policy block, or budget exhaustion:** do not convert the task to a clean result.

The task is marked `assessed_no_anomaly` only when every currently matched input point has a retained clean assessment and tracking was not truncated. If the match set exceeds the bounded tracking capacity, the task remains partial rather than being falsely marked clean.

## Safe execution constraints

The planner itself sends no requests. The Adaptive Behavior module applies the existing scope, safe-method, sensitive-input, high-risk-route, time, point-count, and request-budget gates before probing. Unknown or state-changing operations are not silently promoted to active tests. Sensitive and high-risk operations remain blocked or require the scanner's existing operator-approval path.

Adaptive history stores bounded hashes and metadata, not request or response bodies. It is tenant-isolated through the saved site profile and is updated only for completed scans with a complete application graph.

## Review cadence

Clean tasks receive progressive review intervals (24, 72, 168, then 336 hours). A due task is actively re-assessed within the ordinary safe-assessment policy; a previous clean result is never treated as permanent proof.

## Operational interpretation

A clean task means the mapped input points were assessed under the recorded safe profile without a reproducible anomaly. It does not mean the entire application is vulnerability-free, nor does it replace periodic full coverage, new discovery, manual review, or independently authorized deeper testing.
