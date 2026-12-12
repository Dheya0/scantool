"""Evidence-led deep discovery of routes, API references and deployment surfaces.

This module records discovery observations and candidate routes. It never reports
ordinary robots/sitemap/API documentation exposure as a vulnerability; separate
detectors must establish a security impact before a finding is emitted.
"""
from __future__ import annotations

import re
from html import unescape
from urllib.parse import urljoin, urlparse

from ..base_module import ScannerModule, got_response


class DeepDiscoveryModule(ScannerModule):
    PHASE = 3

    MAX_JS_FILES = 40
    MAX_NEW_URLS = 60
    MAX_ROBOTS_PATHS = 80
    MAX_SITEMAPS = 6
    MAX_SITEMAP_URLS = 500
    MAX_DOCUMENT_BYTES = 1024 * 1024
    MAX_SCRIPT_BYTES = 1024 * 1024
    MAX_DISCOVERY_RECORDS = 500

    HIGH_VALUE_PATHS = (
        "/graphql", "/api", "/openapi.json", "/swagger.json", "/graphiql",
    )
    STATIC_EXTENSIONS = (
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
        ".ico", ".woff", ".woff2", ".ttf", ".map", ".mp4", ".pdf",
    )
    _PATH_IN_JS = re.compile(r"""["'`](/[^"'\`\s]{1,240})["'`]""")
    _STRING_LITERAL = re.compile(r"""["'`]([^"'\`\r\n]{1,240})["'`]""")
    _SITEMAP_LOC = re.compile(r"(?is)<loc\s*>(.*?)</loc\s*>")

    def __init__(self, context):
        super().__init__(context)
        self._new_url_count = 0
        self._inventory = {
            "robots": {"url": "", "disallow_paths": [], "allow_paths": [], "sitemaps": []},
            "sitemaps": [],
            "javascript": {"files_analyzed": [], "route_candidates": [], "graphql_hints": []},
            "api_candidates": [],
        }

    def run(self):
        self.logger.info("Deep discovery started.")
        stages = (
            ("robots", self._process_robots),
            ("sitemaps", self._process_sitemap),
            ("javascript", self._mine_javascript),
            ("api_candidates", self._probe_high_value_paths),
        )
        for name, operation in stages:
            try:
                operation()
            except Exception as exc:
                self.logger.warning("Deep discovery stage %s failed: %s", name, exc, exc_info=True)
        self.context.set_shared_data("deep_discovery_inventory", self._inventory)
        self.context.set_shared_data("deep_discovery_summary", {
            "new_urls_added": self._new_url_count,
            "sitemaps_read": len(self._inventory["sitemaps"]),
            "javascript_files_analyzed": len(self._inventory["javascript"]["files_analyzed"]),
            "javascript_route_candidates": len(self._inventory["javascript"]["route_candidates"]),
            "graphql_hints": len(self._inventory["javascript"]["graphql_hints"]),
            "api_candidates": len(self._inventory["api_candidates"]),
            "vulnerabilities_reported_by_discovery": 0,
        })
        self.logger.info(
            "Deep discovery finished: %s new URLs, %s JS routes, %s API candidates.",
            self._new_url_count,
            len(self._inventory["javascript"]["route_candidates"]),
            len(self._inventory["api_candidates"]),
        )

    def _urls_container(self):
        urls = self.context.get_shared_data("urls_found")
        if not isinstance(urls, set):
            urls = set(urls or [])
            self.context.set_shared_data("urls_found", urls)
        return urls

    def _add_url(self, url: str) -> bool:
        """Publish only normalized, in-scope HTTP(S) route candidates under a strict cap."""
        if not isinstance(url, str) or not url.strip():
            return False
        candidate = urljoin(self.context.target_url, url.strip())
        parsed = urlparse(candidate)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or not self.context.is_in_scope(candidate)
        ):
            return False
        normalized = parsed._replace(fragment="").geturl()
        urls = self._urls_container()
        if normalized in urls or self._new_url_count >= self.MAX_NEW_URLS:
            return False
        urls.add(normalized)
        self._new_url_count += 1
        return True

    @staticmethod
    def _read_bounded_response(response, max_bytes):
        if response is None:
            return None
        try:
            try:
                declared = int(response.headers.get("Content-Length", "0") or "0")
            except (TypeError, ValueError):
                declared = 0
            if declared > max_bytes:
                return None
            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                chunks, total = [], 0
                for chunk in iterator(chunk_size=8192):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        return None
                    chunks.append(chunk)
                encoding = getattr(response, "encoding", None) or "utf-8"
                try:
                    return b"".join(chunks).decode(encoding, errors="replace")
                except LookupError:
                    return b"".join(chunks).decode("utf-8", errors="replace")
            body = str(getattr(response, "text", "") or "")
            if len(body.encode("utf-8", errors="replace")) > max_bytes:
                return None
            return body
        except (OSError, ValueError, TypeError, UnicodeError):
            return None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

    def _request_text(self, url, *, max_bytes, accept):
        if not self.context.is_in_scope(url):
            return None, None
        response = None
        try:
            response = self.context.make_request(
                "get", url,
                headers={"Accept": accept},
                timeout=min(8, max(1, int(self.context.options.get("timeout", 8)))),
                allow_redirects=True,
                stream=True,
                observe_passive=False,
            )
            if not got_response(response) or response.status_code != 200:
                if response is not None:
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
                return response, None
            return response, self._read_bounded_response(response, max_bytes)
        except Exception:
            if response is not None:
                close = getattr(response, "close", None)
                if callable(close):
                    close()
            self.logger.debug("Discovery request failed for %s.", url, exc_info=True)
            return None, None

    def _process_robots(self):
        robots_url = urljoin(self.context.target_url, "/robots.txt")
        self._inventory["robots"]["url"] = robots_url
        response, body = self._request_text(
            robots_url, max_bytes=256 * 1024, accept="text/plain"
        )
        if body is None:
            return []

        disallowed, allowed, sitemaps = [], [], []
        for raw_line in body.splitlines()[:3000]:
            line = raw_line.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            directive, value = line.split(":", 1)
            directive, value = directive.strip().casefold(), value.strip()
            if not value:
                continue
            if directive == "disallow" and value != "/":
                disallowed.append(value[:240])
            elif directive == "allow":
                allowed.append(value[:240])
            elif directive == "sitemap":
                candidate = urljoin(robots_url, value)
                if self.context.is_in_scope(candidate):
                    sitemaps.append(candidate)

        self._inventory["robots"]["disallow_paths"] = list(dict.fromkeys(disallowed))[:self.MAX_ROBOTS_PATHS]
        self._inventory["robots"]["allow_paths"] = list(dict.fromkeys(allowed))[:self.MAX_ROBOTS_PATHS]
        self._inventory["robots"]["sitemaps"] = list(dict.fromkeys(sitemaps))[:self.MAX_SITEMAPS]

        # Disallow paths are retained as passive leads. They are not enqueued
        # automatically, because robots directives are crawl instructions, not
        # authorization to probe sensitive or state-changing routes.
        self.context.set_shared_data(
            "robots_route_candidates",
            [
                {"path": path, "source": "robots.txt", "candidate_only": True}
                for path in self._inventory["robots"]["disallow_paths"]
            ],
        )
        return self._inventory["robots"]["sitemaps"]

    def _process_sitemap(self):
        declared = self._inventory["robots"].get("sitemaps", [])
        candidates = list(dict.fromkeys(
            declared + [urljoin(self.context.target_url, "/sitemap.xml")]
        ))[:self.MAX_SITEMAPS]
        pending = list(candidates)
        visited = set()
        added = 0
        while pending and len(visited) < self.MAX_SITEMAPS and added < self.MAX_SITEMAP_URLS:
            sitemap_url = pending.pop(0)
            if sitemap_url in visited or not self.context.is_in_scope(sitemap_url):
                continue
            visited.add(sitemap_url)
            response, body = self._request_text(
                sitemap_url, max_bytes=self.MAX_DOCUMENT_BYTES,
                accept="application/xml, text/xml, application/gzip, */*",
            )
            if body is None:
                continue

            locs = [
                unescape(match.strip())
                for match in self._SITEMAP_LOC.findall(body)[:self.MAX_SITEMAP_URLS]
                if match.strip()
            ]
            entry = {
                "url": sitemap_url,
                "status": getattr(response, "status_code", 200),
                "loc_count": len(locs),
                "added_in_scope": 0,
                "nested_sitemaps": 0,
            }
            for location in locs:
                absolute = urljoin(sitemap_url, location)
                parsed = urlparse(absolute)
                if not self.context.is_in_scope(absolute):
                    continue
                if parsed.path.lower().endswith((".xml", ".xml.gz")) and len(pending) + len(visited) < self.MAX_SITEMAPS:
                    if absolute not in visited and absolute not in pending:
                        pending.append(absolute)
                        entry["nested_sitemaps"] += 1
                    continue
                if self._add_url(absolute):
                    entry["added_in_scope"] += 1
                    added += 1
                    if added >= self.MAX_SITEMAP_URLS:
                        break
            self._inventory["sitemaps"].append(entry)

        self._inventory["sitemaps"] = self._inventory["sitemaps"][:self.MAX_SITEMAPS]

    def _mine_javascript(self):
        urls = set(self._urls_container())
        assets = self.context.get_shared_data("asset_references", set()) or set()
        if isinstance(assets, (list, tuple, set)):
            urls.update(assets)
        js_files = sorted(
            url for url in urls
            if isinstance(url, str)
            and urlparse(url).path.lower().endswith((".js", ".mjs", ".cjs"))
            and self.context.is_in_scope(url)
        )[:self.MAX_JS_FILES]

        js_endpoints = self.context.get_shared_data("js_endpoints")
        if not isinstance(js_endpoints, set):
            js_endpoints = set(js_endpoints or [])
            self.context.set_shared_data("js_endpoints", js_endpoints)

        route_candidates, graphql_hints = set(), set()
        for js_url in js_files:
            response, body = self._request_text(
                js_url, max_bytes=self.MAX_SCRIPT_BYTES,
                accept="application/javascript, text/javascript, */*",
            )
            if body is None:
                continue
            self._inventory["javascript"]["files_analyzed"].append(js_url)

            for match in self._PATH_IN_JS.finditer(body):
                reference = match.group(1)
                if reference.lower().split("?", 1)[0].endswith(self.STATIC_EXTENSIONS):
                    continue
                candidate = urljoin(js_url, reference)
                if self.context.is_in_scope(candidate):
                    route_candidates.add(candidate)

            # GraphQL literal hints are evidence for routing only, never findings.
            for match in self._STRING_LITERAL.finditer(body):
                literal = match.group(1).strip()
                if "graphql" not in literal.casefold():
                    continue
                candidate = urljoin(js_url, literal) if literal.startswith(("/", "http://", "https://")) else ""
                if candidate and self.context.is_in_scope(candidate):
                    graphql_hints.add(candidate)

        for candidate in sorted(route_candidates)[:self.MAX_DISCOVERY_RECORDS]:
            js_endpoints.add(candidate)
            self._add_url(candidate)
        for candidate in sorted(graphql_hints)[:50]:
            js_endpoints.add(candidate)

        self._inventory["javascript"]["route_candidates"] = sorted(route_candidates)[:self.MAX_DISCOVERY_RECORDS]
        self._inventory["javascript"]["graphql_hints"] = sorted(graphql_hints)[:50]

    def _probe_high_value_paths(self):
        apis = self.context.get_shared_data("apis_found")
        if not isinstance(apis, set):
            apis = set(apis or [])
            self.context.set_shared_data("apis_found", apis)

        for path in self.HIGH_VALUE_PATHS:
            endpoint = urljoin(self.context.target_url, path)
            if not self.context.is_in_scope(endpoint):
                continue
            response, body = self._request_text(
                endpoint, max_bytes=256 * 1024,
                accept="application/json, application/graphql-response+json, text/plain, */*",
            )
            if response is None or body is None:
                continue
            content_type = str(response.headers.get("Content-Type", "")).lower()
            kind = None
            if path in {"/openapi.json", "/swagger.json"}:
                if (
                    ("json" in content_type or body.lstrip().startswith("{"))
                    and re.search(r'"(?:openapi|swagger)"\s*:', body)
                    and re.search(r'"paths"\s*:', body)
                ):
                    kind = "openapi_or_swagger"
            elif path == "/graphql":
                if "graphql" in content_type or re.search(
                    r'"(?:data|errors)"\s*:', body[:4000]
                ):
                    kind = "graphql_endpoint_candidate"
            elif path == "/api":
                if "json" in content_type and body.lstrip().startswith(("{", "[")):
                    kind = "api_root_candidate"
            elif path == "/graphiql":
                if "html" in content_type and re.search(r"graphiql|graphql", body[:8000], re.I):
                    kind = "graphql_ide_candidate"

            if kind:
                apis.add(endpoint)
                self._inventory["api_candidates"].append({
                    "url": endpoint,
                    "kind": kind,
                    "status": response.status_code,
                    "content_type": content_type[:100],
                })

