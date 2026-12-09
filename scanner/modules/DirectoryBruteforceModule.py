"""Application-derived route discovery without a fixed path dictionary.

Route candidates come from links, forms, JavaScript/API observations, OpenAPI-like
metadata, robots.txt and sitemap.xml. Clearly sensitive file references are
reported from their source without requesting their contents.
"""
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse, urlunparse

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class DirectoryBruteforceModule(ScannerModule):
    PHASE = 2

    MAX_CANDIDATE_PATHS = 100
    MAX_DISCOVERY_DOCUMENT_BYTES = 120_000
    STATIC_EXTENSIONS = (
        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
        ".woff", ".woff2", ".ttf", ".ico", ".map",
    )
    SENSITIVE_FILE_PARTS = {
        ".env", ".git", ".svn", ".hg", "backup", "backups", "dump",
        "config", "configuration", "credentials", "secrets", "private",
        "keystore", "id_rsa", "id_ed25519", "passwd", "shadow", "database",
    }

    def __init__(self, context: ScanContext):
        super().__init__(context)
        self.max_workers = min(8, max(1, int(self.context.options.get("thread_count", 8))))
        self.max_paths = min(
            self.MAX_CANDIDATE_PATHS,
            max(10, int(self.context.options.get("route_discovery_max_paths", 80))),
        )
        self._data_lock = threading.Lock()
        self._path_sources = {}
        self._sensitive_references = []
        self._stateful_route_candidates = []

    @classmethod
    def _is_sensitive_path(cls, path: str) -> bool:
        segments = [
            segment.casefold()
            for segment in (urlparse(str(path or "")).path or "").split("/")
            if segment
        ]
        for segment in segments:
            tokens = set(re.split(r"[^a-z0-9.]+", segment))
            if (
                segment in cls.SENSITIVE_FILE_PARTS
                or tokens.intersection(cls.SENSITIVE_FILE_PARTS)
                or segment.startswith((".env.", ".git", "backup.", "config."))
                or segment.endswith((".bak", ".old", ".backup", ".dump", ".sql"))
            ):
                return True
        return False

    @staticmethod
    def _is_stateful_route(path: str) -> bool:
        tokens = {
            token.casefold()
            for token in re.split(r"[/_.\\-]+", urlparse(str(path or "")).path or "")
            if token
        }
        return bool(tokens.intersection({
            "logout", "signout", "delete", "remove", "destroy", "reset",
            "transfer", "payment", "checkout", "purchase", "unsubscribe",
            "revoke", "confirm", "submit", "create", "update", "upload",
        }))

    @staticmethod
    def _extract_nested_routes(value, output, depth=0):
        if depth > 6 or len(output) >= 500:
            return
        if isinstance(value, dict):
            for key, item in list(value.items())[:100]:
                if isinstance(key, str) and (
                    key.startswith("/") or key.casefold() in {
                        "path", "url", "href", "endpoint", "route", "uri"
                    }
                ):
                    if key.startswith("/"):
                        output.append(key)
                    elif isinstance(item, str):
                        output.append(item)
                DirectoryBruteforceModule._extract_nested_routes(item, output, depth + 1)
        elif isinstance(value, list):
            for item in value[:100]:
                DirectoryBruteforceModule._extract_nested_routes(item, output, depth + 1)

    def run(self):
        self.logger.info("Starting application-derived route discovery...")
        paths = self._load_dynamic_wordlists()
        sensitive = self.context.get_shared_data("sensitive_route_references", []) or []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(self._check_path, path) for path in paths]
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception:
                    self.logger.debug("Route discovery task failed.", exc_info=True)

        self.context.set_shared_data("route_discovery_summary", {
            "candidate_paths": len(paths),
            "paths_checked": len(paths),
            "sensitive_references": len(sensitive),
            "stateful_route_candidates": len(self._stateful_route_candidates),
            "fixed_wordlist_used": False,
            "sensitive_file_content_requested": False,
            "methods_used": ["HEAD", "GET-fallback-on-405"],
        })
        self.logger.info(
            "Application-derived route discovery completed: %s probe paths, %s sensitive source references.",
            len(paths), len(sensitive),
        )

    def _add_route_candidate(self, value, source, candidates):
        if not isinstance(value, str) or not value.strip():
            return
        absolute = urljoin(self.context.target_url, value.strip())
        parsed = urlparse(absolute)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or not self.context.is_in_scope(absolute)
        ):
            return
        path = urlunparse(parsed._replace(query="", fragment="")).rstrip("/") or "/"
        if path.lower().endswith(self.STATIC_EXTENSIONS):
            return
        if self._is_sensitive_path(path):
            self._sensitive_references.append({
                "path": parsed.path,
                "source": source,
                "content_requested": False,
                "candidate_only": True,
            })
            return
        candidates.setdefault(path, set()).add(source)

    def _read_public_discovery_documents(self, candidates):
        for document_name in ("robots.txt", "sitemap.xml"):
            document_url = urljoin(self.context.target_url, "/" + document_name)
            response = None
            try:
                response = self.context.make_request(
                    "get",
                    document_url,
                    timeout=5,
                    allow_redirects=False,
                    stream=True,
                )
                if response is None or response.status_code != 200:
                    continue

                chunks = []
                total = 0
                iterator = getattr(response, "iter_content", None)
                if callable(iterator):
                    for chunk in iterator(chunk_size=8192):
                        if not chunk:
                            continue
                        remaining = self.MAX_DISCOVERY_DOCUMENT_BYTES - total
                        if remaining <= 0:
                            break
                        chunk = chunk[:remaining]
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= self.MAX_DISCOVERY_DOCUMENT_BYTES:
                            break
                    body = b"".join(chunks).decode("utf-8", "replace")
                else:
                    body = str(getattr(response, "text", "") or "")[
                        :self.MAX_DISCOVERY_DOCUMENT_BYTES
                    ]
            except Exception:
                self.logger.debug(
                    "Could not retrieve or parse %s.", document_name, exc_info=True
                )
                continue
            finally:
                if response is not None:
                    try:
                        response.close()
                    except Exception:
                        pass

            if document_name == "robots.txt":
                for raw_line in body.splitlines()[:3000]:
                    line = raw_line.split("#", 1)[0].strip()
                    if ":" not in line:
                        continue
                    key, value = line.split(":", 1)
                    if key.strip().casefold() in {"allow", "disallow", "sitemap"} and value.strip():
                        self._add_route_candidate(value.strip(), "robots.txt", candidates)
            else:
                for match in re.findall(r"(?is)<loc>\s*(.*?)\s*</loc>", body):
                    self._add_route_candidate(
                        match.strip().replace("&amp;", "&"),
                        "sitemap.xml",
                        candidates,
                    )

    def _load_dynamic_wordlists(self) -> list:
        """Collect routes and route parents from application evidence, not canned names."""
        candidates = {}
        target = urlparse(self.context.target_url)

        for value in self.context.get_shared_data("urls_found", set()) or set():
            self._add_route_candidate(value, "crawler_link", candidates)

        for form in self.context.get_shared_data("forms_found", []) or []:
            if isinstance(form, dict) and form.get("url"):
                self._add_route_candidate(form["url"], "discovered_form", candidates)

        for store_key in (
            "js_endpoints", "apis_found", "api_operations",
            "openapi_documents", "api_schemas", "browser_network_observations",
        ):
            records = self.context.get_shared_data(store_key, []) or []
            if isinstance(records, (set, tuple)):
                records = list(records)
            if isinstance(records, str):
                records = [records]
            if isinstance(records, dict):
                records = [records]
            for record in list(records)[:200]:
                if isinstance(record, str):
                    self._add_route_candidate(record, store_key, candidates)
                else:
                    nested = []
                    self._extract_nested_routes(record, nested)
                    for value in nested:
                        self._add_route_candidate(value, store_key, candidates)

        # Parent route prefixes are inferred from observed application paths.
        observed_paths = list(candidates.keys())
        for path in observed_paths:
            parsed = urlparse(path)
            if parsed.netloc != target.netloc:
                continue
            segments = [segment for segment in parsed.path.split("/") if segment]
            for count in range(1, min(len(segments), 5)):
                parent = "/" + "/".join(segments[:count])
                self._add_route_candidate(parent, "observed_route_parent", candidates)

        self._read_public_discovery_documents(candidates)

        self._sensitive_references = list(self._sensitive_references)
        self.context.set_shared_data(
            "sensitive_route_references",
            self._sensitive_references[:100],
        )
        self._path_sources = candidates
        return sorted(candidates)[:self.max_paths]

    def _check_path(self, path: str):
        """Check route existence with HEAD; skip action-like routes entirely."""
        absolute = urljoin(self.context.target_url, path.lstrip("/"))
        if not self.context.is_in_scope(absolute):
            return
        if self._is_stateful_route(absolute):
            with self._data_lock:
                self._stateful_route_candidates.append({
                    "url": absolute,
                    "source": sorted(self._path_sources.get(path, set())),
                    "probe_sent": False,
                })
            return
        response = None
        try:
            response = self.context.make_request(
                "head", absolute, timeout=5, allow_redirects=False
            )
            if response is None or response.status_code == 405:
                response = self.context.make_request(
                    "get", absolute, timeout=5, allow_redirects=False, stream=True
                )
            if response is not None and response.status_code in {200, 401, 403}:
                self._process_found_path(path, absolute, response.status_code)
        except Exception:
            self.logger.debug("Route probe failed for %s.", absolute, exc_info=True)
        finally:
            if response is not None and getattr(response, "raw", None) is not None:
                try:
                    response.close()
                except Exception:
                    pass

    def _process_found_path(self, path: str, url: str, status_code: int):
        source_names = sorted(self._path_sources.get(path, set()))
        self.logger.info(
            "Discovered application route: %s (HTTP %s; source=%s)",
            url, status_code, ",".join(source_names),
        )
        with self._data_lock:
            interesting = self.context.get_shared_data("interesting_paths", set()) or set()
            interesting.add(url)
            self.context.set_shared_data("interesting_paths", interesting)
            sources = self.context.get_shared_data("route_discovery_sources", {}) or {}
            sources[url] = source_names
            self.context.set_shared_data("route_discovery_sources", sources)
