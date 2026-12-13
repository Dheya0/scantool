# Discovery Intelligence

This document describes the shared P1 discovery pipeline.

## Shared JavaScript analysis

UniversalCrawlerModule and DeepDiscoveryModule use scanner.discovery_intelligence as the common static parser. It analyzes bounded JavaScript source for fetch, axios-style calls, XMLHttpRequest.open, WebSocket, EventSource, route literals, static imports, import-map references and source-map declarations.

For each scoped script, the inventory stores:
- a canonical script URL and SHA-256 digest of the analyzed source;
- the pages that referenced the script;
- bounded API endpoint candidates, observed HTTP methods, protocol hints and parameter names;
- bounded same-scope JavaScript imports and an optional source-map URL.

It does not persist JavaScript source, response bodies, parameter values, credentials, cookie values or payload examples. Dynamic imports are inventoried and fetched only through the scanner's normal scoped HTTP boundary. Import recursion is bounded.

Static observations are candidates, not confirmed vulnerabilities. A string that resembles an API route does not itself create a finding.

## Sitemap discovery

The shared sitemap walker reads:
- the default sitemap.xml and sitemap_index.xml locations;
- sitemap URLs explicitly declared in robots.txt;
- recursively nested sitemap indexes and their URL sets.

Only documents and page URLs that pass the current scan scope are retained. XML documents containing a DTD or entity declaration are rejected. Document count, response bytes, child sitemap count and discovered page count are bounded. Successfully processed documents are tracked within the scan to avoid duplicate fetches across discovery modules.

Sitemap membership is structural evidence only. It does not prove that a route is reachable or vulnerable.

## API contract and JavaScript parameter inventory

OpenAPI 3 and Swagger 2 parsing now records:
- all scoped top-level server bases and server-variable defaults;
- route templates, HTTP methods, operation identifiers and tags;
- path, query, header, cookie and request-body parameter names and types;
- read-only classification from HTTP method and declared read-only metadata;
- source contract references and forms derived from the operation.

Undeclared path placeholders are retained as inferred path parameters. Remote specification references are not fetched. Example and default values do not enter persistent discovery metadata.

JavaScript-discovered network calls are promoted to the same API route inventory, with deterministic operation identifiers and parameter-name metadata. They also create form/input records so downstream input-analysis modules can consume the extracted contract.

## Relationship graph

The application graph now represents:
- page to script: loads_script;
- script to API candidate: declares_endpoint;
- script to script: imports_script;
- API endpoint to operation: supports_operation;
- operation or endpoint to input: accepts_parameter;
- page to form: contains_form;
- API contract to endpoint: documents_endpoint;
- sitemap index to child sitemap: indexes_sitemap.

These relationships express static declarations and observed source relationships. They do not establish that a script actually executed or that a user action caused a request. Browser telemetry may provide stronger observed correlations, but remains explicitly marked as observational rather than causal.

## Bounds and safety

The shared analyzer has fixed per-source, endpoint, import and parameter caps. Sitemap traversal has fixed document and URL caps. All URLs are normalized through the active scan scope gate before they are shared or graphed. The HTTP request layer continues to apply P0 response-size, redirect, authorization and network-operation controls.

Active endpoint testing remains governed by the separate scan assessment policy. Discovery does not bypass critical-route approval, robots policy, or safe-assessment checks.


## Asset provenance and authentication surfaces

Graph nodes retain a bounded `discovery_sources` list. When the same canonical asset is reached through the crawler, page inventory, JavaScript analysis, API contracts, or browser observations, the graph accumulates the source names instead of silently replacing the earlier producer. Query parameter names are represented as input-field assets; values are removed before graph construction.

Authentication-sensitive routes can create `authentication_point` nodes. Scan configuration and browser-session observations can create `auth_session_context` nodes, but the graph stores only a bounded state label (for example, `authenticated`, `unauthenticated`, or `authentication_configured_unverified`). Session identifiers, cookie values, tokens, and credentials are never retained. A configured credential is not treated as proof that authentication succeeded.

## Asset-level test coverage

The core request boundary records bounded request observations with the module name, pipeline stage, HTTP method, safe asset locator, sanitized input names, response outcome, and declared authentication context. Query values, request bodies, cookies, authorization headers, and response bodies are not copied into the coverage record.

The coverage report reconciles those request observations with graph assets and input fields:
- Discovery-stage requests populate discovery observations only; they do not count as security tests.
- A detector-stage request counts only when the target returned an HTTP response. Policy blocks, scope denials, local transport failures, and requests that never reached the target remain attempts or gaps.
- Input fields count as tested only when the request observation names the same field and location.
- Each untested asset includes a reason code and relevant skipped, failed, timed-out, or unstarted modules.
- Authentication context is recorded as supplied or confirmed metadata. A configured or attempted login is not automatically upgraded to authenticated.

A completed module phase therefore cannot, by itself, claim complete asset coverage. A scan with discovered but untested routes or input fields reports partial coverage.