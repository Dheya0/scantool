"""Shared, bounded discovery intelligence for JavaScript and XML sitemaps.

The module stores structural metadata only: scoped URLs, HTTP methods, safe
parameter names, asset/page relationships and sitemap topology. It never
retains application response bodies, examples or parameter values.
"""
from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

MAX_JAVASCRIPT_BYTES = 1024 * 1024
MAX_JS_ENDPOINTS = 300
MAX_JS_IMPORTS = 160
MAX_JS_PARAMETERS = 80
MAX_SITEMAP_BYTES = 2 * 1024 * 1024
MAX_SITEMAP_DOCUMENTS = 24
MAX_SITEMAP_URLS = 2000
MAX_SITEMAP_CHILDREN = 1000

_SENSITIVE_PARAMETER = re.compile(
    r"(?i)(?:password|passwd|secret|token|authorization|credential|cookie|session|"
    r"api[_-]?key|private[_-]?key|signature|otp|totp|csrf|xsrf|email|phone|"
    r"address|ssn|dob|access[_-]?key)"
)
_TEMPLATE_VALUE = re.compile(r"\$\{\s*([A-Za-z_$][\w$]*)\s*\}")
_TEMPLATE_BLOCK = re.compile(r"\$\{[^}]{0,180}\}")
_PARAMETER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-\[\]]{0,79}$")
_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
_ROUTE_PREFIX = re.compile(r"(?i)(?:^|/)(?:api|graphql|rest|rpc|v[1-9]\d*)(?:/|$)")
_STATIC_SUFFIXES = (".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".svg", ".woff", ".ico")

# Recognize common network call sites without treating every quoted string as
# an endpoint. Template placeholders are replaced with names, never values.
_CALL_PATTERNS = (
    re.compile(
        r"""(?is)\bfetch\s*\(\s*(['"\x60])(?P<url>.*?)\1""",
    ),
    re.compile(
        r"""(?is)\b(?:axios|http|client|api)\s*\.\s*(?P<method>get|post|put|patch|delete|head|options)\s*\(\s*(['"\x60])(?P<url>.*?)\2""",
    ),
    re.compile(
        r"""(?is)\b(?:open)\s*\(\s*(['"])(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"\x60])(?P<url>.*?)\3""",
    ),
    re.compile(
        r"""(?is)\bnew\s+(?P<protocol>WebSocket|EventSource)\s*\(\s*(['"\x60])(?P<url>.*?)\2""",
    ),
)
_REQUEST_CONFIG_CALL_PATTERN = re.compile(
    r"(?is)(?<![\w$])(?:(?:axios|http|client|api)\s*\.\s*request|axios|(?:\$|jQuery)\s*\.\s*ajax|\$http)\s*\(\s*\{"
)
_IMPORT_PATTERN = re.compile(
    r"""(?is)(?:\bimport\s*(?:[^;]*?\sfrom\s*)?|\bexport\s+[^;]*?\sfrom\s*|\bimport\s*\(|\brequire\s*\()\s*(['"])(?P<url>[^'"]{1,500})\1"""
)
_SOURCE_MAP_PATTERN = re.compile(r"(?im)^\s*//[#@]\s*sourceMappingURL\s*=\s*(\S+)")
_ROUTE_STRING_PATTERN = re.compile(
    r"""(?is)(['"\x60])(?P<url>(?:https?:)?//[^'"\x60\s]{1,500}|/(?:api|graphql|rest|rpc|v[1-9]\d*)(?:/[^'"\x60\s]{0,400})?)\1"""
)
_PARAMS_OBJECT_PATTERN = re.compile(r"(?is)\b(params|data|headers)\s*:\s*\{([^{}]{1,2000})\}")
_OBJECT_KEY_PATTERN = re.compile(r"""(?:^|[,{\s])(['"]?)([A-Za-z_$][\w$.-]{0,79})\1\s*:""")
_URL_SEARCH_PARAMS_PATTERN = re.compile(
    r"""(?is)new\s+URLSearchParams\s*\(\s*\{([^{}]{1,2000})\}\s*\)"""
)
_FETCH_OPTIONS_PATTERN = re.compile(r"""(?is)^\s*,\s*\{([^{}]{0,2000})\}""")
_FETCH_METHOD_PATTERN = re.compile(
    r"""(?is)\bmethod\s*:\s*["']?(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b"""
)


def _safe_url(context, candidate: str, base_url: str):
    if not isinstance(candidate, str) or not candidate or len(candidate) > 4096:
        return None
    try:
        resolved = urljoin(base_url, candidate.strip())
        parsed = urlsplit(resolved)
        if parsed.scheme.lower() in {"ws", "wss"}:
            resolved = parsed._replace(
                scheme="https" if parsed.scheme.lower() == "wss" else "http"
            ).geturl()
    except Exception:
        return None
    normalizer = getattr(context, "normalize_discovery_url", None)
    if callable(normalizer):
        return normalizer(resolved, base_url)
    try:
        resolved = urljoin(base_url, resolved)
        checker = getattr(context, "is_in_scope", None)
        if callable(checker) and checker(resolved):
            return resolved
    except Exception:
        return None
    return None


def _normalise_js_literal(value: str) -> str:
    value = str(value or "").strip()
    if not value or len(value) > 1000:
        return ""
    value = value.replace("\\/", "/")
    value = _TEMPLATE_VALUE.sub(lambda match: "{" + match.group(1) + "}", value)
    value = _TEMPLATE_BLOCK.sub("{dynamic}", value)
    # Static values are not needed in discovered route metadata.
    parts = urlsplit(value)
    if parts.query:
        keys = []
        for key, _value in parse_qsl(parts.query, keep_blank_values=True, max_num_fields=100):
            if key and not _SENSITIVE_PARAMETER.search(key):
                keys.append(key)
        query = "&".join(f"{key}=" for key in sorted(set(keys))[:40])
        value = parts._replace(query=query, fragment="").geturl()
    else:
        value = parts._replace(fragment="").geturl()
    return value


def _parameter_records(source: str, url: str):
    result = {}
    for key, _value in parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=100):
        name = str(key or "").strip()
        if name and _PARAMETER_NAME.fullmatch(name) and not _SENSITIVE_PARAMETER.search(name):
            result[(name, "query")] = {"name": name, "location": "query", "type": "string"}

    path_text = urlsplit(url).path
    for match in re.finditer(r"\{([A-Za-z0-9_$]+)\}", path_text):
        name = match.group(1)
        if name and not _SENSITIVE_PARAMETER.search(name):
            result[(name, "path")] = {"name": name, "location": "path", "type": "string"}

    for match in _PARAMS_OBJECT_PATTERN.finditer(source):
        location = {"params": "query", "data": "body", "headers": "header"}.get(
            match.group(1).casefold(), "body"
        )
        for key_match in _OBJECT_KEY_PATTERN.finditer(match.group(2)):
            name = key_match.group(2)
            if _PARAMETER_NAME.fullmatch(name) and not _SENSITIVE_PARAMETER.search(name):
                result[(name, location)] = {
                    "name": name, "location": location, "type": "string"
                }

    for match in _URL_SEARCH_PARAMS_PATTERN.finditer(source):
        for key_match in _OBJECT_KEY_PATTERN.finditer(match.group(1)):
            name = key_match.group(2)
            if _PARAMETER_NAME.fullmatch(name) and not _SENSITIVE_PARAMETER.search(name):
                result[(name, "query")] = {
                    "name": name, "location": "query", "type": "string"
                }
    return sorted(result.values(), key=lambda item: (item["location"], item["name"]))[
        :MAX_JS_PARAMETERS
    ]



def _extract_balanced_js_object(source: str, start: int, max_chars: int = 12000):
    """Return one bounded JS object literal, respecting strings and comments."""
    if not isinstance(source, str) or start < 0 or start >= len(source) or source[start] != "{":
        return None
    end_limit = min(len(source), start + max_chars)
    depth = 0
    quote = None
    escaped = False
    line_comment = False
    block_comment = False
    index = start
    while index < end_limit:
        char = source[index]
        next_char = source[index + 1] if index + 1 < end_limit else ""
        if line_comment:
            if char in "\r\n":
                line_comment = False
            index += 1
            continue
        if block_comment:
            if char == "*" and next_char == "/":
                block_comment = False
                index += 2
            else:
                index += 1
            continue
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char == "/" and next_char == "/":
            line_comment = True
            index += 2
            continue
        if char == "/" and next_char == "*":
            block_comment = True
            index += 2
            continue
        if char in ("'", '"', chr(96)):
            quote = char
            index += 1
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
        index += 1
    return None


def _split_js_object_properties(object_literal: str):
    """Split only top-level object properties; nested values remain opaque."""
    if not isinstance(object_literal, str) or len(object_literal) < 2:
        return {}
    source = object_literal[1:-1]
    parts = []
    start = 0
    curly = square = paren = 0
    quote = None
    escaped = False
    line_comment = block_comment = False
    index = 0
    while index < len(source):
        char = source[index]
        next_char = source[index + 1] if index + 1 < len(source) else ""
        if line_comment:
            if char in "\r\n":
                line_comment = False
            index += 1
            continue
        if block_comment:
            if char == "*" and next_char == "/":
                block_comment = False
                index += 2
            else:
                index += 1
            continue
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char == "/" and next_char == "/":
            line_comment = True
            index += 2
            continue
        if char == "/" and next_char == "*":
            block_comment = True
            index += 2
            continue
        if char in ("'", '"', chr(96)):
            quote = char
        elif char == "{":
            curly += 1
        elif char == "}":
            curly = max(0, curly - 1)
        elif char == "[":
            square += 1
        elif char == "]":
            square = max(0, square - 1)
        elif char == "(":
            paren += 1
        elif char == ")":
            paren = max(0, paren - 1)
        elif char == "," and curly == square == paren == 0:
            parts.append(source[start:index].strip())
            start = index + 1
        index += 1
    if source[start:].strip():
        parts.append(source[start:].strip())

    properties = {}
    for part in parts[:100]:
        curly = square = paren = 0
        quote = None
        escaped = False
        colon = -1
        for index, char in enumerate(part):
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
                continue
            if char in ("'", '"', chr(96)):
                quote = char
            elif char == "{":
                curly += 1
            elif char == "}":
                curly = max(0, curly - 1)
            elif char == "[":
                square += 1
            elif char == "]":
                square = max(0, square - 1)
            elif char == "(":
                paren += 1
            elif char == ")":
                paren = max(0, paren - 1)
            elif char == ":" and curly == square == paren == 0:
                colon = index
                break
        if colon <= 0:
            continue
        raw_key = part[:colon].strip()
        key_match = re.fullmatch(r"""(?s)(?:'([^'\\]*)'|"([^"\\]*)"|([A-Za-z_$][\w$.-]{0,79}))""", raw_key)
        if not key_match:
            continue
        key = next((value for value in key_match.groups() if value is not None), "")
        properties[key.casefold()] = part[colon + 1:].strip()
    return properties


def _js_string_literal(value: str) -> str:
    """Read one quoted JS literal without evaluating JavaScript."""
    raw = str(value or "").strip()
    if len(raw) < 2 or raw[0] not in ("'", '"', chr(96)) or raw[-1] != raw[0]:
        return ""
    inner = raw[1:-1]
    if raw[0] == chr(96) and re.search(r"\$\{", inner):
        return inner
    inner = inner.replace("\\\\/", "/")
    inner = inner.replace("\\\\'", "'").replace('\\\\"', '"').replace("\\\\" + chr(96), chr(96))
    return inner


def _request_config_records(source: str):
    """Yield bounded request-config object properties without evaluating JS."""
    records = []
    for match in _REQUEST_CONFIG_CALL_PATTERN.finditer(source):
        object_literal = _extract_balanced_js_object(source, match.end() - 1)
        if not object_literal:
            continue
        properties = _split_js_object_properties(object_literal)
        raw_url = _js_string_literal(
            properties.get("url") or properties.get("uri") or properties.get("endpoint") or ""
        )
        if not raw_url:
            continue
        raw_method = _js_string_literal(
            properties.get("method") or properties.get("type") or ""
        )
        method = raw_method.upper() if raw_method else "GET"
        if method not in _HTTP_METHODS:
            continue
        base_url = _js_string_literal(properties.get("baseurl") or "")
        records.append({
            "url": raw_url,
            "method": method,
            "method_source": "explicit" if raw_method else "framework_default",
            "base_url": base_url,
            "source": object_literal,
        })
        if len(records) >= MAX_JS_ENDPOINTS:
            break
    return records


def analyse_javascript(source: str, script_url: str, page_url: str, context):
    """Extract bounded endpoint, import and input-name metadata from one JS source."""
    if not isinstance(source, str) or not source:
        return None
    source_bytes = source.encode("utf-8", "replace")
    if len(source_bytes) > MAX_JAVASCRIPT_BYTES:
        source = source_bytes[:MAX_JAVASCRIPT_BYTES].decode("utf-8", "ignore")
    safe_script = _safe_url(context, script_url, page_url or script_url)
    safe_page = _safe_url(context, page_url, script_url or page_url)
    if not safe_script:
        return None

    endpoints = {}
    for pattern in _CALL_PATTERNS:
        for match in pattern.finditer(source):
            raw = _normalise_js_literal(match.group("url"))
            if not raw or raw.lower().startswith(("javascript:", "data:", "blob:", "#")):
                continue
            method = str(match.groupdict().get("method") or "GET").upper()
            if method == "GET" and match.group(0).lstrip().casefold().startswith("fetch"):
                tail = source[match.end():match.end() + 2400]
                options = _FETCH_OPTIONS_PATTERN.match(tail)
                if options:
                    method_match = _FETCH_METHOD_PATTERN.search(options.group(1))
                    if method_match:
                        method = method_match.group(1).upper()
            protocol = str(match.groupdict().get("protocol") or "http_api").lower()
            safe_endpoint = _safe_url(context, raw, safe_script)
            if not safe_endpoint:
                continue
            endpoint_parts = urlsplit(safe_endpoint)
            safe_query_names = [
                key for key, _value in parse_qsl(
                    endpoint_parts.query, keep_blank_values=True, max_num_fields=100
                )
                if key and not _SENSITIVE_PARAMETER.search(key)
            ]
            safe_endpoint = urlunsplit((
                endpoint_parts.scheme, endpoint_parts.netloc, endpoint_parts.path,
                urlencode([(key, "") for key in sorted(set(safe_query_names))[:40]]), "",
            ))
            path = urlsplit(safe_endpoint).path.lower()
            if any(path.endswith(suffix) for suffix in _STATIC_SUFFIXES):
                continue
            parameters = _parameter_records(source, safe_endpoint)
            identity = (safe_endpoint, method, protocol)
            existing = endpoints.get(identity)
            if existing:
                known = {(item["name"], item["location"]) for item in existing["parameters"]}
                existing["parameters"].extend(
                    item for item in parameters
                    if (item["name"], item["location"]) not in known
                )
                existing["parameters"] = existing["parameters"][:MAX_JS_PARAMETERS]
            else:
                endpoints[identity] = {
                    "url": safe_endpoint,
                    "method": method if method in _HTTP_METHODS else "GET",
                    "protocol": protocol,
                    "parameters": parameters,
                    "evidence": "javascript_network_call",
                }
            if len(endpoints) >= MAX_JS_ENDPOINTS:
                break
        if len(endpoints) >= MAX_JS_ENDPOINTS:
            break

    # Request-config APIs store URL and HTTP method in the same object. Parse
    # only top-level scalar fields so nested "method" keys cannot override it.
    for config in _request_config_records(source):
        raw = _normalise_js_literal(config["url"])
        if not raw or raw.lower().startswith(("javascript:", "data:", "blob:", "#")):
            continue
        request_base = safe_script
        if config.get("base_url"):
            normalized_base = _normalise_js_literal(config["base_url"])
            request_base = _safe_url(context, normalized_base, safe_script)
            if not request_base:
                continue
        if config.get("base_url") and not urlsplit(raw).scheme and not raw.startswith("//"):
            resolved_raw = urljoin(request_base.rstrip("/") + "/", raw.lstrip("/"))
        else:
            resolved_raw = raw
        safe_endpoint = _safe_url(context, resolved_raw, request_base)
        if not safe_endpoint:
            continue
        endpoint_parts = urlsplit(safe_endpoint)
        safe_query_names = [
            key for key, _value in parse_qsl(
                endpoint_parts.query, keep_blank_values=True, max_num_fields=100
            )
            if key and not _SENSITIVE_PARAMETER.search(key)
        ]
        safe_endpoint = urlunsplit((
            endpoint_parts.scheme, endpoint_parts.netloc, endpoint_parts.path,
            urlencode([(key, "") for key in sorted(set(safe_query_names))[:40]]), "",
        ))
        path = urlsplit(safe_endpoint).path.lower()
        if any(path.endswith(suffix) for suffix in _STATIC_SUFFIXES):
            continue
        method = config["method"]
        identity = (safe_endpoint, method, "http_api")
        parameters = _parameter_records(config["source"], safe_endpoint)
        if identity in endpoints:
            known = {
                (item["name"], item["location"])
                for item in endpoints[identity]["parameters"]
            }
            endpoints[identity]["parameters"].extend(
                item for item in parameters
                if (item["name"], item["location"]) not in known
            )
            endpoints[identity]["parameters"] = endpoints[identity]["parameters"][:MAX_JS_PARAMETERS]
        else:
            endpoints[identity] = {
                "url": safe_endpoint,
                "method": method,
                "protocol": "http_api",
                "parameters": parameters,
                "evidence": "javascript_request_config",
                "method_source": config["method_source"],
            }
        if len(endpoints) >= MAX_JS_ENDPOINTS:
            break

    # Capture API-shaped strings not attached to one of the known call signatures.
    # These are lower-confidence candidates, and do not overwrite explicit methods.
    for match in _ROUTE_STRING_PATTERN.finditer(source):
        raw = _normalise_js_literal(match.group("url"))
        if not raw:
            continue
        safe_endpoint = _safe_url(context, raw, safe_script)
        if not safe_endpoint:
            continue
        parts = urlsplit(safe_endpoint)
        if not _ROUTE_PREFIX.search(parts.path):
            continue
        identity = (safe_endpoint, "GET", "http_api")
        if not any(item.get("url") == safe_endpoint for item in endpoints.values()):
            endpoints[identity] = {
                "url": safe_endpoint,
                "method": "GET",
                "protocol": "http_api",
                "parameters": _parameter_records(source, safe_endpoint),
                "evidence": "javascript_route_literal",
            }
        if len(endpoints) >= MAX_JS_ENDPOINTS:
            break

    imports = set()
    for match in _IMPORT_PATTERN.finditer(source):
        raw = match.group("url").strip()
        if raw.startswith(("data:", "blob:", "javascript:", "#")):
            continue
        safe_import = _safe_url(context, raw, safe_script)
        if safe_import:
            path = urlsplit(safe_import).path.lower()
            if any(path.endswith(suffix) for suffix in (".js", ".mjs", ".cjs")):
                imports.add(safe_import)
        if len(imports) >= MAX_JS_IMPORTS:
            break

    source_map = _SOURCE_MAP_PATTERN.search(source)
    source_map_url = None
    if source_map:
        source_map_url = _safe_url(context, source_map.group(1), safe_script)
        if source_map_url and not urlsplit(source_map_url).path.lower().endswith(".map"):
            source_map_url = None

    digest = hashlib.sha256(source_bytes[:MAX_JAVASCRIPT_BYTES]).hexdigest()
    return {
        "script_url": safe_script,
        "page_url": safe_page,
        "script_kind": "inline" if safe_page and safe_page == safe_script else "external",
        "content_sha256": digest,
        "endpoints": list(endpoints.values()),
        "imports": sorted(imports),
        "source_map_url": source_map_url,
        "bytes_analyzed": min(len(source_bytes), MAX_JAVASCRIPT_BYTES),
    }


def _context_shared_get(context, key: str, default=None):
    getter = getattr(context, "get_shared_data", None)
    if callable(getter):
        return getter(key, default)
    for attribute in ("shared_data", "shared"):
        store = getattr(context, attribute, None)
        if isinstance(store, dict):
            return store.get(key, default)
    return default


def _context_shared_set(context, key: str, value):
    setter = getattr(context, "set_shared_data", None)
    if callable(setter):
        setter(key, value)
        return True
    for attribute in ("shared_data", "shared"):
        store = getattr(context, attribute, None)
        if isinstance(store, dict):
            store[key] = value
            return True
    return False


def record_javascript_analysis(context, analysis: dict):
    """Merge one sanitized JS analysis into scan-wide shared intelligence."""
    if not isinstance(analysis, dict):
        return
    merger = getattr(context, "merge_javascript_analysis", None)
    if callable(merger):
        merger(analysis)
    else:
        script_url = str(analysis.get("script_url") or "")
        page_url = str(analysis.get("page_url") or "")
        if script_url and page_url:
            records = _context_shared_get(context, "page_script_relationships", [])
            if isinstance(records, list):
                pair = {"page_url": page_url, "script_url": script_url}
                if pair not in records:
                    records.append(pair)
                _context_shared_set(context, "page_script_relationships", records)
    endpoints = analysis.get("endpoints", [])
    if isinstance(endpoints, list):
        target_set = _context_shared_get(context, "js_endpoints")
        if target_set is None:
            target_set = set()
        for item in endpoints[:MAX_JS_ENDPOINTS]:
            if isinstance(item, dict) and item.get("url"):
                target_set.add(item["url"])
        _context_shared_set(context, "js_endpoints", target_set)


def javascript_analysis_known(context, script_url: str) -> bool:
    inventory = context.get_shared_data("javascript_asset_inventory", {})
    return isinstance(inventory, dict) and script_url in inventory


def parse_sitemap_document(content: str):
    """Parse a bounded sitemap index or urlset without resolving remote entities."""
    if (
        not isinstance(content, str) or not content
        or len(content.encode("utf-8", "replace")) > MAX_SITEMAP_BYTES
        or re.search(r"(?is)<!DOCTYPE|<!ENTITY", content)
    ):
        return None
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, ValueError, TypeError):
        return None
    root_name = str(root.tag).rsplit("}", 1)[-1].casefold()
    if root_name == "sitemapindex":
        kind = "index"
    elif root_name == "urlset":
        kind = "urlset"
    else:
        return None

    def local_name(tag):
        return str(tag).rsplit("}", 1)[-1].casefold()

    locations = []
    for element in root.iter():
        if local_name(element.tag) != "loc":
            continue
        value = (element.text or "").strip()
        if value and len(value) <= 4096:
            locations.append(value)
        if len(locations) >= MAX_SITEMAP_CHILDREN:
            break
    return {"kind": kind, "locations": locations}


def discover_sitemaps(context, declared_sitemaps=None, logger=None):
    """Walk robots-declared and default sitemap documents with strict count/scope caps."""
    candidates = [urljoin(context.target_url, "/sitemap.xml"),
                  urljoin(context.target_url, "/sitemap_index.xml")]
    candidates.extend(list(declared_sitemaps or [])[:MAX_SITEMAP_CHILDREN])
    queue = list(candidates)
    queued = set()
    processed = set()
    discovered_urls = set()
    documents = []
    index_relations = []
    request_count = 0

    while queue and request_count < MAX_SITEMAP_DOCUMENTS and len(discovered_urls) < MAX_SITEMAP_URLS:
        candidate = queue.pop(0)
        safe_candidate = _safe_url(context, candidate, context.target_url)
        if not safe_candidate or safe_candidate in queued or safe_candidate in processed:
            continue
        queued.add(safe_candidate)

        lock = getattr(context, "_shared_lock", None)
        if lock:
            with lock:
                prior = context.shared_data.get("sitemap_documents_processed", set())
                if not isinstance(prior, set):
                    prior = set()
                if safe_candidate in prior:
                    continue
                prior.add(safe_candidate)
                context.shared_data["sitemap_documents_processed"] = prior
        processed.add(safe_candidate)
        request_count += 1

        response = None
        try:
            response = context.make_request("get", safe_candidate, timeout=8)
            if response is None:
                continue
            if int(getattr(response, "status_code", 0) or 0) != 200:
                close = getattr(response, "close", None)
                if callable(close):
                    close()
                continue
            body = str(getattr(response, "text", "") or "")
            if len(body.encode("utf-8", "replace")) > MAX_SITEMAP_BYTES:
                continue
            parsed = parse_sitemap_document(body)
            if not parsed:
                continue
            locations = []
            child_documents = []
            for raw_location in parsed["locations"]:
                safe_location = _safe_url(context, raw_location, safe_candidate)
                if not safe_location:
                    continue
                if parsed["kind"] == "index":
                    if len(queue) < MAX_SITEMAP_DOCUMENTS * 2 and safe_location not in queued:
                        queue.append(safe_location)
                        child_documents.append(safe_location)
                else:
                    locations.append(safe_location)
                    discovered_urls.add(safe_location)
                    if len(discovered_urls) >= MAX_SITEMAP_URLS:
                        break
            documents.append({
                "url": safe_candidate,
                "kind": parsed["kind"],
                "url_count": len(locations),
                "child_count": len(child_documents),
                "child_sitemaps": child_documents[:100],
            })
            if child_documents:
                index_relations.append({
                    "index_url": safe_candidate,
                    "child_sitemaps": child_documents[:100],
                })
        except Exception as exc:
            if logger:
                logger.debug("Sitemap discovery failed for a scoped document: %s", type(exc).__name__)
        finally:
            try:
                if "response" in locals() and response is not None:
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
            except Exception:
                pass

    if discovered_urls:
        context.merge_discovery_results(urls=discovered_urls)
    context.set_shared_data("sitemap_discovered_urls", discovered_urls)
    sitemap_merger = getattr(context, "merge_sitemap_inventory", None)
    if callable(sitemap_merger):
        sitemap_merger(documents, index_relations)
    else:
        context.set_shared_data("sitemap_document_inventory", documents[:MAX_SITEMAP_DOCUMENTS])
        context.set_shared_data("sitemap_index_relations", index_relations[:MAX_SITEMAP_DOCUMENTS])
    if logger:
        logger.info(
            "Sitemap discovery collected %d URLs from %d scoped documents.",
            len(discovered_urls), len(documents),
        )
    return {
        "urls": discovered_urls,
        "documents": documents,
        "index_relations": index_relations,
    }
