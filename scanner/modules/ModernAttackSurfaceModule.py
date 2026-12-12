"""Modern application-surface discovery and low-noise security checks.

Covers protocol and deployment surfaces that classic injection modules miss:
CORS trust decisions, OpenAPI/Swagger exposure, WebSocket transport references,
JavaScript source maps, and accidental Git metadata exposure.

All probes are same-scope, bounded, non-destructive GET requests routed through
ScanContext so network scope, rate, operation, and cancellation budgets remain
authoritative. Public API documentation is inventoried, not classified as a
vulnerability by itself.
"""
import json
import re
from urllib.parse import urljoin, urlparse

from ..base_module import ScannerModule, got_response


class ModernAttackSurfaceModule(ScannerModule):
    # Run after the discovery/crawler phase so JavaScript and API URLs are populated.
    PHASE = 4
    MAX_BASE_URLS = 6
    MAX_JS_FILES = 10
    MAX_DOC_ENDPOINTS = 8
    MAX_SOURCE_MAP_BYTES = 250_000

    CORS_PROBE_ORIGINS = (
        "https://cors-audit-a.invalid",
        "https://cors-audit-b.invalid",
    )
    SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)", re.I)
    WS_RE = re.compile(r"ws://[^\s\"']+", re.I)
    GIT_HEAD_RE = re.compile(r"^\s*ref:\s+refs/heads/[A-Za-z0-9._/-]+\s*$")

    DOC_PATHS = (
        "/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs",
        "/swagger/v1/swagger.json", "/graphql",
        "/.well-known/openid-configuration", "/.git/HEAD",
    )

    @staticmethod
    def _close_response(response):
        close = getattr(response, "close", None)
        if callable(close):
            close()

    def _read_bounded_text(self, response, max_bytes=None):
        """Read a decoded response body without buffering an unbounded payload."""
        limit = int(max_bytes or self.MAX_SOURCE_MAP_BYTES)
        try:
            content_length = int(response.headers.get("Content-Length", "0") or "0")
        except (TypeError, ValueError):
            content_length = 0
        if content_length > limit:
            self._close_response(response)
            return None

        try:
            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                body = bytearray()
                for chunk in iterator(chunk_size=8192):
                    if not chunk:
                        continue
                    if len(body) + len(chunk) > limit:
                        return None
                    body.extend(chunk)
                encoding = getattr(response, "encoding", None) or "utf-8"
                return bytes(body).decode(encoding, errors="replace")

            # Lightweight fallback for deterministic test doubles only.
            text = str(getattr(response, "text", "") or "")
            encoded = text.encode("utf-8", errors="replace")
            if len(encoded) > limit:
                return None
            return text
        except (OSError, ValueError, UnicodeError):
            return None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

    def _discover_script_urls(self):
        """Use crawler results first, with a bounded homepage fallback."""
        discovered = {
            u for u in (
                set(self.context.get_shared_data("urls_found", set()) or set())
                | set(self.context.get_shared_data("asset_references", set()) or set())
            )
            if isinstance(u, str)
            and urlparse(u).path.lower().endswith((".js", ".mjs", ".cjs"))
            and self.context.is_in_scope(u)
        }
        if discovered:
            return sorted(discovered)[:self.MAX_JS_FILES]

        response = self.context.make_request(
            "get",
            self.context.target_url,
            headers={"Accept": "text/html, application/xhtml+xml"},
            stream=True,
            observe_passive=False,
        )
        if not got_response(response) or response.status_code != 200:
            if response is not None:
                self._close_response(response)
            return []

        html = self._read_bounded_text(response, self.MAX_SOURCE_MAP_BYTES)
        if html is None:
            return []

        script_pattern = re.compile(
            r"""<script\b[^>]*\bsrc\s*=\s*(?:["']([^"']+)["']|([^\s>]+))""",
            re.I,
        )
        for match in script_pattern.finditer(html):
            reference = (match.group(1) or match.group(2) or "").strip()
            if not reference or reference.startswith(("data:", "javascript:")):
                continue
            candidate = urljoin(self.context.target_url, reference)
            if (
                urlparse(candidate).path.lower().endswith(".js")
                and self.context.is_in_scope(candidate)
            ):
                discovered.add(candidate)
            if len(discovered) >= self.MAX_JS_FILES:
                break
        return sorted(discovered)[:self.MAX_JS_FILES]

    def run(self):
        self.logger.info("Modern attack-surface discovery started.")
        base_urls = self._base_urls()
        if not base_urls:
            self.logger.info("No in-scope application URLs available.")
            return

        inventory = {
            "api_documentation": [], "identity_metadata": [],
            "websocket_references": [], "source_maps": [],
            "git_metadata": [], "cors_checks": [],
        }
        self._discover_documentation(inventory)
        self._check_cors(base_urls, inventory)
        self._inspect_javascript(inventory)
        discovered = {key: len(value) for key, value in inventory.items() if value}
        self.context.set_shared_data("modern_attack_surface_inventory", inventory)

        if discovered:
            self.context.add_vulnerability(
                name="Modern Application Attack-Surface Inventory",
                severity="Info",
                description=(
                    "Additional application surfaces were identified for review. "
                    "Inventory entries are observations, not automatically security "
                    "vulnerabilities; separately evidenced CORS, source-map, WebSocket, "
                    "or Git-metadata checks are reported independently."
                ),
                cwe="CWE-200",
                remediation=(
                    "Review discovered API, identity, WebSocket, source-map, and "
                    "deployment metadata surfaces. Restrict administrative/build "
                    "artifacts and apply explicit origin and transport policies."
                ),
                evidence={"surface_counts": discovered, "surfaces": inventory},
                confidence=0.99,
            )
        self.logger.info("Modern attack-surface discovery finished: %s", discovered)

    def _base_urls(self):
        values = {self.context.target_url}
        values.update(
            u for u in self.context.get_shared_data("urls_found", set())
            if isinstance(u, str) and u.startswith(("http://", "https://"))
        )
        target = urlparse(self.context.target_url)
        same_origin, seen = [], set()
        for value in sorted(values):
            parsed = urlparse(value)
            target_port = target.port or (443 if target.scheme == "https" else 80)
            parsed_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if (
                parsed.scheme in ("http", "https") and parsed.hostname
                and parsed.hostname.lower() == (target.hostname or "").lower()
                and parsed_port == target_port and self.context.is_in_scope(value)
            ):
                normalized = parsed._replace(fragment="").geturl()
                if normalized not in seen:
                    seen.add(normalized)
                    same_origin.append(normalized)
        return same_origin[:self.MAX_BASE_URLS]

    def _discover_documentation(self, inventory):
        root = self.context.target_url.rstrip("/") + "/"
        for path in self.DOC_PATHS[:self.MAX_DOC_ENDPOINTS]:
            endpoint = urljoin(root, path)
            if not self.context.is_in_scope(endpoint):
                continue
            response = self.context.make_request(
                "get", endpoint,
                headers={"Accept": "application/json, text/plain, */*"},
                stream=True,
                observe_passive=False,
            )
            if not got_response(response) or response.status_code != 200:
                if response is not None:
                    self._close_response(response)
                continue

            content_type = str(response.headers.get("Content-Type", "")).lower()
            body = self._read_bounded_text(response, self.MAX_SOURCE_MAP_BYTES)
            if body is None:
                continue

            if path == "/.git/HEAD":
                if self.GIT_HEAD_RE.match(body.strip()):
                    inventory["git_metadata"].append({"url": endpoint, "kind": "git_head"})
                    self.context.add_vulnerability(
                        name="Exposed Git Repository Metadata",
                        severity="Low",
                        description=(
                            "The public web root serves a valid .git/HEAD reference. "
                            "This confirms repository metadata exposure; it does not by "
                            "itself prove that the full repository is downloadable."
                        ),
                        cwe="CWE-538",
                        remediation=(
                            "Deny access to .git and other VCS metadata at the web-server "
                            "and reverse-proxy layers; verify that repository objects and "
                            "source archives are not publicly reachable."
                        ),
                        evidence={"url": endpoint, "status_code": response.status_code,
                                  "exposed_reference": body.strip()[:120]},
                        confidence=0.99,
                    )
                continue

            if path == "/.well-known/openid-configuration":
                try:
                    data = json.loads(body)
                except (ValueError, json.JSONDecodeError):
                    continue
                if isinstance(data, dict) and data.get("issuer"):
                    inventory["identity_metadata"].append({
                        "url": endpoint,
                        "issuer": str(data.get("issuer"))[:200],
                        "authorization_endpoint_present": bool(data.get("authorization_endpoint")),
                        "jwks_uri_present": bool(data.get("jwks_uri")),
                    })
                continue

            is_graphql = path == "/graphql" and (
                "graphql" in content_type or "graphql" in body[:500].lower()
            )
            is_openapi = (
                ('"openapi"' in body and '"paths"' in body)
                or ('"swagger"' in body and '"paths"' in body)
            )
            if is_openapi:
                inventory["api_documentation"].append({
                    "url": endpoint, "kind": "openapi_or_swagger",
                    "content_type": content_type[:100],
                })
            elif is_graphql:
                inventory["api_documentation"].append({
                    "url": endpoint, "kind": "graphql_endpoint"
                })

    def _check_cors(self, base_urls, inventory):
        candidates = [
            u for u in base_urls
            if any(token in urlparse(u).path.lower()
                   for token in ("/api", "/graphql", "/user", "/account", "/profile"))
        ]
        if not candidates:
            candidates = base_urls[:2]
        for endpoint in candidates[:3]:
            observed = []
            for origin in self.CORS_PROBE_ORIGINS:
                response = self.context.make_request(
                    "get", endpoint,
                    headers={"Origin": origin, "Accept": "application/json, text/plain, */*"},
                    stream=True,
                )
                if not got_response(response):
                    observed = []
                    break
                headers = {str(k).lower(): str(v).strip()
                           for k, v in response.headers.items()}
                request_headers = getattr(getattr(response, "request", None), "headers", {})
                observed.append({
                    "origin": origin,
                    "allow_origin": headers.get("access-control-allow-origin", ""),
                    "allow_credentials": headers.get("access-control-allow-credentials", "").lower(),
                    "vary": headers.get("vary", ""),
                    "status": response.status_code,
                    "cookie_sent": bool(request_headers.get("Cookie")),
                })
                self._close_response(response)
            if len(observed) != 2:
                continue

            reflected = all(
                item["allow_origin"] == item["origin"]
                and item["allow_credentials"] == "true"
                for item in observed
            )
            wildcard = all(item["allow_origin"] == "*" for item in observed)
            if reflected:
                inventory["cors_checks"].append({
                    "url": endpoint,
                    "result": "arbitrary_origin_reflection_with_credentials",
                    "vary_origin": all("origin" in item["vary"].lower() for item in observed),
                })
                self.context.add_vulnerability(
                    name="CORS Trusts Arbitrary Origins with Credentials",
                    # Cookie transmission alone does not prove sensitive response access.
                    severity="Medium",
                    description=(
                        "Two independent attacker-controlled Origin values were both "
                        "reflected in Access-Control-Allow-Origin while "
                        "Access-Control-Allow-Credentials was true. This is a strong "
                        "misconfiguration signal; impact depends on whether sensitive "
                        "authenticated responses are exposed."
                    ),
                    cwe="CWE-942",
                    remediation=(
                        "Use an exact allowlist of trusted origins. Never reflect arbitrary "
                        "Origin values when credentials are enabled. Add Vary: Origin when "
                        "responses legitimately vary by origin, and restrict sensitive "
                        "endpoints independently."
                    ),
                    evidence={"url": endpoint, "probes": observed},
                    confidence=0.90,
                )
            elif wildcard:
                inventory["cors_checks"].append({
                    "url": endpoint, "result": "wildcard_origin"
                })

    def _inspect_javascript(self, inventory):
        js_urls = self._discover_script_urls()
        seen_ws, seen_maps = set(), set()

        for js_url in js_urls:
            response = self.context.make_request("get", js_url, stream=True, observe_passive=False)
            if not got_response(response) or response.status_code != 200:
                if response is not None:
                    self._close_response(response)
                continue
            code = self._read_bounded_text(response, self.MAX_SOURCE_MAP_BYTES)
            if code is None:
                continue

            if urlparse(js_url).scheme == "https":
                for match in self.WS_RE.finditer(code):
                    reference = match.group(0)[:240]
                    if reference.startswith("ws://") and reference not in seen_ws:
                        seen_ws.add(reference)
                        inventory["websocket_references"].append({
                            "source": js_url, "reference": reference
                        })
                        self.context.add_vulnerability(
                            name="Insecure WebSocket Transport Reference",
                            severity="Info",
                            description=(
                                "An HTTPS application script contains a ws:// endpoint "
                                "reference. Static code evidence does not prove the reference "
                                "is executed at runtime; confirm usage and review the endpoint "
                                "transport before treating this as an exploitable issue."
                            ),
                            cwe="CWE-319",
                            remediation=(
                                "Use wss:// for WebSocket connections from HTTPS pages, "
                                "and validate the WebSocket Origin on the server."
                            ),
                            evidence={"source_url": js_url, "code_reference": reference},
                            confidence=0.72,
                        )

            for match in self.SOURCE_MAP_RE.finditer(code):
                map_ref = match.group(1).strip().strip(chr(34) + chr(39))
                if map_ref.startswith("data:"):
                    continue
                map_url = urljoin(js_url, map_ref)
                if map_url in seen_maps or not self.context.is_in_scope(map_url):
                    continue
                seen_maps.add(map_url)
                map_response = self.context.make_request("get", map_url, stream=True, observe_passive=False)
                if not got_response(map_response) or map_response.status_code != 200:
                    if map_response is not None:
                        self._close_response(map_response)
                    continue
                map_body = self._read_bounded_text(map_response, self.MAX_SOURCE_MAP_BYTES)
                if map_body is None:
                    continue
                try:
                    source_map = json.loads(map_body)
                except (ValueError, json.JSONDecodeError):
                    continue
                if not isinstance(source_map, dict):
                    continue
                sources = source_map.get("sources", [])
                source_content = source_map.get("sourcesContent", [])
                embedded_count = sum(
                    1 for item in source_content if isinstance(item, str) and item
                ) if isinstance(source_content, list) else 0
                if embedded_count:
                    source_count = len(sources) if isinstance(sources, list) else 0
                    inventory["source_maps"].append({
                        "url": map_url, "source_count": source_count,
                        "embedded_source_count": embedded_count,
                    })
                    self.context.add_vulnerability(
                        name="Public JavaScript Source Map Contains Embedded Sources",
                        severity="Low",
                        description=(
                            "A publicly retrievable JavaScript source map contains embedded "
                            "sourcesContent. This exposes original client-side source code "
                            "and may reveal internal paths or implementation details; it "
                            "does not automatically imply secret disclosure."
                        ),
                        cwe="CWE-540",
                        remediation=(
                            "Do not publish production source maps with sourcesContent unless "
                            "required. If maps are needed for monitoring, upload them privately "
                            "to the error-monitoring service and block public access."
                        ),
                        evidence={
                            "url": map_url, "source_count": source_count,
                            "embedded_source_count": embedded_count,
                            "response_bytes_checked": len(map_body.encode("utf-8", errors="ignore")),
                        },
                        confidence=0.99,
                    )
