# Finding Intelligence (P1 / P2)

## Pipeline boundaries

The scanner treats application discovery and vulnerability assessment as separate concerns:

1. **Discovery** inventories pages, routes, forms, input fields, scripts, API contracts, and observed relationships. An inventory record is not a vulnerability.
2. **Passive discovery observations** are tagged with `origin_stage=discovery` and `detection_origin=passive_discovery_observation`. They are observations of content already returned by the application.
3. **Detection engines** run after discovery phases and are tagged with `origin_stage=detection`. Their claims are normalized before they enter the common finding collection.
4. **Correlation** attaches findings to application-graph assets, linked forms and fields, source assets, and safe request references.
5. **Verification** validates the evidence already collected. It does not issue a second request or claim that the application was actively retested.

A finding may record both discovery and detector provenance when independent stages report the same weakness.

## Stable finding identity

The display title is not the deduplication key. The versioned identity is derived from:

- Canonical asset locator (scheme, host, port, and path; URL credentials, query values, and fragments are omitted).
- CWE identifier where supplied; otherwise a normalized weakness family.
- HTTP method.
- Input location and parameter name.
- Source engine only when no asset locator can be established.

This merges title variants reported by different engines when they describe the same weakness at the same request surface. Different CWE classes, methods, parameters, and input locations remain separate. Findings without a trustworthy common asset locator are not merged across engines.

Each consolidated finding has a deterministic `finding_id`, an identity hash, a request reference (only when an actual request locator exists), source aliases, module provenance, and bounded evidence references. Static source-code findings can link to a JavaScript asset without inventing a tested HTTP request.

## Evidence verification and confidence

Evidence is classified by what is present, not by a module's title or confidence claim. A status code or elapsed time alone is not a response proof. A differential result requires a material comparison difference; a response-verified result requires a probe input and an observable response marker or equivalent proof signal.

Confidence is capped by evidence strength. Critical and High claims with insufficient evidence remain visible but require review. Severity labels are normalized; duplicate reports can escalate severity, but risk is not double-counted. The report also includes a severity/confidence priority score and a priority band. The CVSS value remains explicitly labeled as a severity-bucket estimate, not an official CVSS calculation.

A multi-engine claim is corroborated only when at least two distinct engines, at least two independently supporting evidence observations, and distinct evidence-reference fingerprints attributed to those engines exist. Repeated or copied proof samples do not count as independent corroboration. Different engine names with one weak, empty, or duplicated observation are shown as multi-source but not independently corroborated.

## Asset, request, and evidence references

Every correlated finding can carry:

- `asset_linkage`: application asset key, type, locator, asset fingerprint, and graph fingerprint.
- `request_linkage`: request reference, safe locator, method, input parameter and location, and related graph input-field keys.
- `evidence_provenance`: evidence-reference IDs and a separate source-asset reference when static analysis points to a script or other resource.
- `correlation`: linked endpoint, related forms, and input-field relationships.

The original evidence object remains available in the scan report. The relational Vulnerability row stores the same evidence plus a namespaced `_finding_intelligence` block with stable identifiers and relationships. Request bodies and query values are not copied into the new linkage metadata.

## Interpretation limits

- Offline evidence verification is not an active retest.
- An engine-provided severity remains a claim; evidence quality and review flags must be considered alongside it.
- A stable identity is designed to consolidate equivalent reports, not to prove that two different requests are interchangeable.
- Findings with incomplete locations remain separate rather than being aggressively merged.


## Distinct finding lifecycle collections

The canonical `vulnerabilities` collection remains available for existing API and report consumers. The report also materializes three explicit views from the canonical records:

- `discovery_observations`: passive observations that have no detector-stage provenance. They are not presented as vulnerability candidates.
- `candidate_findings`: detector claims that have not passed the evidence-integrity gate or still require manual review.
- `verified_findings`: detector findings whose retained evidence passed offline evidence-integrity assessment.

The `verified` label means evidence-supported by the scanner's local integrity rules. It does **not** mean that an additional active exploit/retest request was issued. The report preserves this distinction explicitly.

## Cross-engine confidence adjustment

Engine names alone do not establish corroboration. Independent corroboration requires at least two distinct engines, at least two supporting observations, evidence-supported strength, and a distinct proof fingerprint across the engine pair. If two engines submit the same proof sample, the result remains a multi-source claim but is not independently corroborated.

Only a corroborated result receives a bounded confidence adjustment. The report records the base confidence, adjustment amount, number of engines with proof, and the reason for applying or withholding the adjustment. The final confidence remains capped by the evidence-class limit, and the priority score is recalculated after that adjustment.