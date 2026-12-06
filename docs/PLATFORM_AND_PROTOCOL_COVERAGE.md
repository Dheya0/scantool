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
| gRPC / gRPC-Web | Response/request content-type indicators |
| Server-Sent Events | EventSource request, response status, MIME type, and message count; event data is never persisted |
| WebSocket | Same-scope browser handshake URL, status, and close observation; frames and message payloads are never persisted |
| SOAP / XML-RPC / JSON-RPC | Content-type and envelope/message indicators |
| CSS | In-scope url() and @import references; external assets are not fetched |
| JSON vendor media types | application/*+json recognition in the crawler |

## Safety and evidence boundaries

- Passive fingerprinting is enabled by default and sends no separate requests.
- WebSocket and SSE message contents are deliberately excluded from stored scan data.
- CSS references are inventoried only when they resolve within the authorized scope.
- Technology evidence records indicator labels and URL paths only; it excludes cookie values, response body snippets, and query strings.
- Discovery of a protocol or endpoint does not prove a vulnerability or full protocol coverage.
- Stateful workflow and role/authorization tests remain separate, explicitly authorized operations.

## Known gaps to prioritize

1. AsyncAPI, WSDL/WADL contract parsing and gRPC reflection inventory.
2. Role-aware comparison across authorized test identities and tenant contexts.
3. Authenticated browser journeys with explicit operator-provided checkpoints.
4. MQTT, Kafka, WebRTC, WebTransport, native mobile and desktop application surfaces.
5. Framework-specific signals hidden by custom gateways, service meshes, and edge infrastructure.
