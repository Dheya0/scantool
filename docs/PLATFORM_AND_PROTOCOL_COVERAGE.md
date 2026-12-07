# Platform and Protocol Coverage

## Design principle

The scanner is language-agnostic at the HTTP and application-surface layers. It inventories observable runtime, framework, frontend, deployment, and protocol indicators; it does not claim that a response marker proves the private server implementation. Technology evidence is bounded, redacted, and confidence-scored from independent signal classes.

## Observable runtime and framework indicators

| Ecosystem | Examples of detectable indicators |
|---|---|
| PHP | PHP session cookie, X-Powered-By, .php route, Laravel, Symfony |
| Python | Uvicorn, Gunicorn, Werkzeug, Django form/admin markers, FastAPI marker |
| Java | JSESSIONID, Servlet, Tomcat, Jetty, Spring, Quarkus, Micronaut |
| .NET | ASP.NET headers/cookies, Web Forms, Kestrel |
| Node.js | Express session/header, Next.js, Nuxt, Fastify, NestJS, Sails |
| Ruby | Rails authenticity token/Turbo markers, Puma, Passenger, WEBrick |
| Go | fasthttp, net/http panic signature, Gin/Fiber/Gorilla markers |
| Rust | Actix Web and Rocket markers |
| Elixir | Phoenix LiveView markers |
| Kotlin / Scala | Ktor and Play Framework markers |

Frontend and CMS signals include React, Vue, Angular, Svelte/SvelteKit, Astro, Ember, Alpine.js, jQuery, Vite, WordPress, Drupal, Joomla, and Magento.

These are indicators, not exhaustive language recognizers. A proxy may hide origin headers, routes may be rewritten, and a framework may be deployed without default fingerprints. Absence of a marker is not evidence that a technology is absent.

## Protocol and content-surface inventory

| Surface | What is currently inventoried |
|---|---|
| REST / JSON | URL and typed inputs from discovered links and supported OpenAPI/Swagger documents |
| GraphQL | Known routes, API references, and the dedicated GraphQL security module |
| gRPC / gRPC-Web | Content-type indicators plus bounded five-byte frame counts, compression flags, and gRPC-Web trailer field names; Protobuf payloads remain opaque |
| Server-Sent Events | EventSource request, response status, MIME type, and message count; event data is never persisted |
| WebSocket | Same-scope browser handshake URL, status, and close observation; frames and message payloads are never persisted |
| SOAP / XML-RPC / JSON-RPC | Content-type and envelope/message indicators |
| CSS | In-scope url() and @import references; external assets are not fetched |
| JSON vendor media types | application/*+json recognition in the crawler |

## Safety and evidence boundaries

- Passive fingerprinting is enabled by default and sends no separate requests.
- WebSocket and SSE message contents, gRPC/gRPC-Web frame payloads, and trailer values are deliberately excluded from stored scan data.
- CSS references are inventoried only when they resolve within the authorized scope.
- Technology evidence records indicator labels and URL paths only; it excludes cookie values, response body snippets, and query strings.
- Discovery of a protocol or endpoint does not prove a vulnerability or full protocol coverage.
- Stateful workflow and role/authorization tests remain separate, explicitly authorized operations.

## Known gaps to prioritize

1. gRPC reflection and Protobuf descriptor/semantic decoding; operator-approved active protocol codecs for gRPC/gRPC-Web, XML-RPC, JSON-RPC, CBOR, and MessagePack.
2. Role-aware comparison across authorized test identities and tenant contexts.
3. Authenticated browser journeys with explicit operator-provided checkpoints.
4. MQTT, Kafka, WebRTC, WebTransport, native mobile and desktop application surfaces.
5. Framework-specific signals hidden by custom gateways, service meshes, and edge infrastructure.

## Unified application contract inventory

The post-crawl phase-3 UniversalApplicationSurfaceModule runs after all crawler modules finish and before phase-4 attack modules begin. It combines OpenAPI metadata collected during discovery with bounded same-scope GET retrieval of AsyncAPI JSON/YAML, WSDL, and WADL documents. It caps each document at 350 KB and limits candidates to 18 per scan.

- **OpenAPI/Swagger:** records document version, path count, scoped endpoints, methods, and operation count from the existing API parser.
- **AsyncAPI 2.x/3.x:** records channels, publish/subscribe actions, message names, protocol labels, and broker hosts only when the host and any nonstandard port are declared in scan scope.
- **WSDL 1.1/2.0:** inventories SOAP binding operations or WSDL 2.0 interface operations, retaining endpoints only when they are in the authorized HTTP scope. External service addresses are discarded.
- **WADL:** records resources and typed query/path/header inputs, plus JSON and XML request representations. JSON representation parameters become typed JSON-body points with empty baseline values; XML representations are marked for XML-aware modules. Only GET/HEAD/OPTIONS operations become ordinary discovery forms by default. An operator may explicitly list POST/PUT/PATCH/DELETE in wadl_allowed_stateful_methods; these become available to already-selected test modules, but are not executed by the inventory module itself.
- **Advisory routing:** maps observed surfaces to candidate scanner modules, but never activates a protocol-specific active module by itself.

The module never follows remote schema references, WSDL imports, XSD locations, or external WADL references. It rejects XML documents containing DTD/entity declarations and performs no broker connections, SOAP requests, WebSocket message exchanges, or state-changing API calls. All candidate requests are GET requests through the central scope and resource-budget path.

## Contract-data minimization

Contract metadata is persisted without URL credentials, query-string values, WADL parameter defaults, or broker URL paths. Non-sensitive query parameter names may be retained with blank values where required to preserve the documented route shape. AsyncAPI server hosts are retained only when the hostname and non-standard port are included in the declared scan scope. The parser stores operation names, parameter names, message names, and protocol metadata, not request/response message bodies.


AsyncAPI broker ports are checked against the target's default HTTP(S) port set and the explicit scope_ports allow-list. A broker on the same hostname is not treated as authorized solely because the hostname matches.


OpenAPI/Swagger candidate responses are validated for a supported version plus a paths object before being inventoried; a generic JSON or XML response is not classified as exposed API documentation. OpenAPI request examples/defaults for sensitive field names (password, token, authorization, email, and related identifiers) are redacted from stored request templates. The API contract reader streams responses under a 350 KB limit and closes the response on every path.


## Inventory-first protocol adapter engine

The scanner now has a registry-backed adapter contract in scanner/protocol_adapters.py. Each adapter exposes metadata inspection, a non-executing review plan, a capability description, and an execution method that is denied by default. The engine currently includes parsers for JSON-RPC 2.0 and XML-RPC. It stores method identifiers, message direction, parameter names/types, and selected structural metadata only; it does not retain request IDs, parameter values, result bodies, fault text, or raw messages.

- JSON-RPC parsing is bounded to 256 KB and 100 batch members. It distinguishes requests, notifications, success/error responses, and parameter shape. Sensitive parameter names and values are excluded.
- XML-RPC parsing is bounded to 256 KB and 8,000 XML nodes. It rejects DTD/entity declarations and retains method names and parameter types only; fault values are never stored.
- Both adapters generate advisory review plans, not active probes. execute() raises PermissionError; no RPC methods are invoked, replayed, or fuzzed.
- Parser availability does not imply active protocol coverage. Any future active adapter must be separately implemented with scope validation, operator selection, request budgets, and explicit state-change controls.

The unified surface router distinguishes parser availability from active testing coverage. JSON-RPC, XML-RPC, gRPC, and gRPC-Web now have bounded metadata parsers, but active execution remains disabled. CBOR, MessagePack, Protocol Buffers, and the messaging brokers remain inventory-only gaps. gRPC reflection and semantic Protobuf decoding are not implemented.


## Passive RPC message metadata capture

The default passive response observer passes already-buffered, bounded HTTP request and response envelopes to the JSON-RPC, XML-RPC, gRPC, and gRPC-Web parsers. This adds no network calls and does not replay a request. The observer requires a same-scope response URL, accepts only matching JSON/XML/gRPC media types, skips unbuffered streaming responses, and enforces the 256 KB parser limit. It stores the endpoint path shape, HTTP method/status, direction, safe RPC operation metadata, frame counts, compression flags, and trailer field names only. Request identifiers, cookies, query values, Protobuf payloads, trailer values, result values, fault text, and raw request/response bodies are never included in the persisted inventory. The per-scan list is capped at 300 observations and deduplicated.

The HTML/PDF report includes a dedicated observed RPC inventory section with endpoint path shape, protocol, direction, safe operation names, parameter names/types, frame counts, compression counts, gRPC-Web trailer field names, and HTTP status. It does not render RPC values, request IDs, Protobuf payloads, trailer values, result bodies, or fault text.


## gRPC and gRPC-Web frame inventory

Dedicated inventory parsers now inspect already-buffered, same-scope gRPC and gRPC-Web HTTP request/response bodies. They validate the five-byte message-frame envelope, frame flags, declared lengths, and a maximum of 100 frames per observed body. gRPC-Web text mode is base64-decoded transiently to inspect framing; the decoded bytes are discarded after parsing.

The stored record contains frame counts, compressed-frame counts, bounded byte totals, transport mode, and (for gRPC-Web trailers) safe field names only. Trailer values, Protobuf payloads, request/response message bytes, and raw bodies are never persisted. No Protobuf schema reflection, descriptor fetch, service invocation, or active gRPC request is performed. These adapters provide framing visibility, not semantic Protobuf decoding or active vulnerability testing.
