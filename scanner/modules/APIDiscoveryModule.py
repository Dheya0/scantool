# /scanner/modules/APIDiscoveryModule.py

import json
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse
import threading

# تأكد من أن PyYAML مثبت: pip install PyYAML
try:
    import yaml
except ImportError:
    yaml = None

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class APIDiscoveryModule(ScannerModule):
    """
    [النسخة النهائية V3 - معمارية ScanContext]
    تكتشف وتحلل ملفات مواصفات API (OpenAPI/Swagger) لزيادة نطاق الفحص (Coverage).
    """
    PHASE = 2  # مرحلة الاستطلاع (Recon/Discovery)
    MAX_SPEC_BYTES = 350_000

    SENSITIVE_INPUT_PARTS = (
        "password", "passwd", "secret", "token", "csrf", "xsrf", "session",
        "authorization", "credential", "apikey", "privatekey", "signature",
        "otp", "mfa", "totp", "email", "phone", "address", "dob", "ssn",
        "accesskey",
    )

    @classmethod
    def _is_sensitive_input_name(cls, name):
        normalized = "".join(ch for ch in str(name or "").lower() if ch.isalnum())
        return any(part in normalized for part in cls.SENSITIVE_INPUT_PARTS)

    @classmethod
    def _redact_sensitive_schema_values(cls, value):
        if isinstance(value, dict):
            return {
                key: "" if cls._is_sensitive_input_name(key)
                else cls._redact_sensitive_schema_values(child)
                for key, child in value.items()
            }
        if isinstance(value, list):
            return [cls._redact_sensitive_schema_values(item) for item in value]
        return value

    def __init__(self, context: ScanContext):
        super().__init__(context)

        self.common_api_paths = [
            # OpenAPI / Swagger
            '/openapi.json', '/swagger.json', '/api/openapi.json', '/api/swagger.json',
            '/v1/swagger.json', '/v2/swagger.json', '/api/v1/swagger.json',
            '/swagger/v1/swagger.json', '/swagger.yaml', '/openapi.yaml', '/api.yaml',
            # Spring Boot & ASP.NET Core Paths
            '/v2/api-docs', '/v3/api-docs', '/swagger/v1/swagger.json',
            # Generic UI / Docs paths that might redirect or contain the spec
            '/api/docs/swagger.json', '/api/docs', '/docs/swagger.json', '/docs', '/swagger-ui.html',
            # GraphQL
            '/graphql', '/graphiql'
        ]

        self.max_workers = min(8, max(1, int(self.context.options.get('thread_count', 8))))
        self.max_spec_candidates = min(
            80, max(10, int(self.context.options.get("api_discovery_max_specs", 60)))
        )
        # [مهم] قفل محلي لحماية قوائم البيانات المشتركة أثناء التحديث المتوازي
        self._data_lock = threading.Lock()

    @staticmethod
    def _looks_like_api_spec_url(url: str) -> bool:
        parsed = urlparse(str(url or ""))
        path = parsed.path.casefold()
        if path.endswith((".yaml", ".yml")):
            return True
        if path.endswith(".json") and any(
            token in path for token in ("openapi", "swagger", "api-doc", "schema", "spec")
        ):
            return True
        return any(
            token in path for token in (
                "/openapi", "/swagger", "/api-doc", "/v3/api-docs",
                "/v2/api-docs", "/schema", "/asyncapi",
            )
        )

    def _candidate_spec_urls(self):
        """Combine standard paths with evidence-derived, same-scope spec references."""
        candidates = {
            urljoin(self.context.target_url, path)
            for path in self.common_api_paths
        }
        for store_key in (
            "api_spec_urls", "openapi_documents", "api_schemas",
            "api_documentation", "js_endpoints", "apis_found", "urls_found",
        ):
            records = self.context.get_shared_data(store_key, []) or []
            if isinstance(records, str):
                records = [records]
            elif isinstance(records, dict):
                records = [records]
            elif isinstance(records, (set, tuple)):
                records = list(records)
            if not isinstance(records, list):
                continue
            for record in records[:500]:
                if isinstance(record, str):
                    raw_url = record
                elif isinstance(record, dict):
                    raw_url = (
                        record.get("url") or record.get("endpoint")
                        or record.get("spec_url") or record.get("path") or ""
                    )
                else:
                    continue
                if not isinstance(raw_url, str) or not raw_url.strip():
                    continue
                candidate = urljoin(self.context.target_url, raw_url.strip())
                parsed = urlparse(candidate)
                trusted_spec_source = store_key in {
                    "api_spec_urls", "openapi_documents", "api_schemas",
                    "api_documentation",
                }
                if (
                    parsed.scheme in {"http", "https"}
                    and parsed.hostname
                    and parsed.username is None
                    and parsed.password is None
                    and self.context.is_in_scope(candidate)
                    and (trusted_spec_source or self._looks_like_api_spec_url(candidate))
                ):
                    # Query strings can contain signed or private values and are
                    # not needed to retrieve the common static specification files.
                    candidates.add(parsed._replace(query="", fragment="").geturl())
                if len(candidates) >= self.max_spec_candidates:
                    break
            if len(candidates) >= self.max_spec_candidates:
                break

        ordered = sorted(
            (url for url in candidates if self.context.is_in_scope(url)),
            key=lambda url: (
                0 if url in {urljoin(self.context.target_url, path) for path in self.common_api_paths} else 1,
                url,
            ),
        )
        return ordered[:self.max_spec_candidates]

    def run(self):
        self.logger.info("Starting bounded API specification discovery...")
        urls_to_check = self._candidate_spec_urls()
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(self._check_api_path, url) for url in urls_to_check]
            for future in futures:
                try:
                    future.result()
                except Exception:
                    self.logger.debug("API specification candidate failed.", exc_info=True)

        self.context.set_shared_data("api_discovery_summary", {
            "candidate_specs": len(urls_to_check),
            "max_candidate_specs": self.max_spec_candidates,
            "source_derived_candidates": sum(
                1 for url in urls_to_check
                if not url.endswith(tuple(self.common_api_paths))
            ),
            "valid_specs": len(self.context.get_shared_data("openapi_contract_inventory", []) or []),
            "remote_references_fetched": 0,
        })
        self.logger.info(
            "API Discovery completed: %s candidate specification URL(s).",
            len(urls_to_check),
        )

    def _read_bounded_spec(self, response):
        """Read an API contract under a strict byte limit and always close its response."""
        try:
            content_length = int(response.headers.get("Content-Length", "0") or "0")
        except (AttributeError, TypeError, ValueError):
            content_length = 0
        if content_length > self.MAX_SPEC_BYTES:
            close = getattr(response, "close", None)
            if callable(close):
                close()
            return None

        try:
            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                body = bytearray()
                for chunk in iterator(chunk_size=8192):
                    if not chunk:
                        continue
                    if len(body) + len(chunk) > self.MAX_SPEC_BYTES:
                        return None
                    body.extend(chunk)
                encoding = getattr(response, "encoding", None) or "utf-8"
                return bytes(body).decode(encoding, errors="replace")
            text = str(getattr(response, "text", "") or "")
            if len(text.encode("utf-8", errors="replace")) > self.MAX_SPEC_BYTES:
                return None
            return text
        except (OSError, ValueError, UnicodeError, AttributeError):
            return None
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

    def _check_api_path(self, spec_url: str):
        """Fetch a candidate and accept it only when it is a valid OpenAPI/Swagger document."""
        try:
            response = self.context.make_request("get", spec_url, timeout=5, stream=True)
            if response is None:
                return
            if response.status_code != 200:
                close = getattr(response, "close", None)
                if callable(close):
                    close()
                return

            text = self._read_bounded_spec(response)
            if text is None:
                return
            headers = getattr(response, "headers", {}) or {}
            content_type = str(headers.get("Content-Type", headers.get("content-type", ""))).lower()
            spec_data = None
            try:
                spec_data = json.loads(text)
            except (json.JSONDecodeError, TypeError):
                if yaml:
                    try:
                        spec_data = yaml.safe_load(text)
                    except Exception:
                        spec_data = None

            if not self._is_openapi_document(spec_data):
                self.logger.debug("Response at %s is not a valid OpenAPI/Swagger document.", spec_url)
                return

            # Public documentation is inventoried; exposure alone is not a vulnerability.
            self.logger.info("Validated OpenAPI/Swagger document at %s", spec_url)
            self._parse_api_spec(text, spec_url, content_type)

        except Exception as e:
            self.logger.debug("API check failed for %s: %s", spec_url, e)

    @staticmethod
    def _is_openapi_document(spec_data):
        if not isinstance(spec_data, dict):
            return False
        paths = spec_data.get("paths")
        if not isinstance(paths, dict):
            return False
        openapi_version = spec_data.get("openapi")
        swagger_version = spec_data.get("swagger")
        return (
            isinstance(openapi_version, str) and openapi_version.startswith("3.")
        ) or swagger_version == "2.0"

    def _resolve_local_ref(self, value, document, seen=None):
        """Resolve bounded local OpenAPI references; never fetch remote references."""
        if not isinstance(value, dict):
            return value
        reference = value.get("$ref")
        if not isinstance(reference, str):
            return value
        if not reference.startswith("#/"):
            return {}
        seen = set(seen or ())
        if reference in seen or len(seen) >= 12:
            return {}
        seen.add(reference)
        node = document
        try:
            for part in reference[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                node = node[part]
        except (KeyError, TypeError):
            return {}
        if isinstance(node, dict) and "$ref" in node:
            return self._resolve_local_ref(node, document, seen)
        return node if isinstance(node, dict) else {}

    def _build_json_schema_sample(self, schema, document, path=(), depth=0, seen=None):
        """Create a bounded JSON request template and primitive input points from a schema."""
        if depth > 5 or not isinstance(schema, dict):
            return None, []

        resolved = self._resolve_local_ref(schema, document, seen)
        if not resolved:
            resolved = schema
        seen = set(seen or ())
        reference = schema.get("$ref")
        if reference:
            if reference in seen:
                return None, []
            seen.add(reference)

        schema_type = resolved.get("type")
        sensitive_path = any(self._is_sensitive_input_name(part) for part in path)
        if schema_type == "object" or isinstance(resolved.get("properties"), dict):
            body = {}
            inputs = []
            properties = resolved.get("properties", {})
            for name, child_schema in list(properties.items())[:50]:
                if not isinstance(name, str) or not isinstance(child_schema, dict):
                    continue
                if child_schema.get("readOnly") is True:
                    continue
                child_path = path + (name,)
                child_value, child_inputs = self._build_json_schema_sample(
                    child_schema, document, child_path, depth + 1, seen
                )
                body[name] = child_value
                inputs.extend(child_inputs)
            if not sensitive_path and "example" in resolved and isinstance(resolved["example"], dict):
                body = self._redact_sensitive_schema_values(resolved["example"])
            elif not sensitive_path and "default" in resolved and isinstance(resolved["default"], dict):
                body = self._redact_sensitive_schema_values(resolved["default"])
            return body, inputs

        if schema_type == "array" or "items" in resolved:
            item_value, item_inputs = self._build_json_schema_sample(
                resolved.get("items", {}), document, path + (0,), depth + 1, seen
            )
            sample = resolved.get("example", resolved.get("default", [item_value]))
            if sensitive_path:
                sample = [item_value] if item_value is not None else []
            elif isinstance(sample, (dict, list)):
                sample = self._redact_sensitive_schema_values(sample)
            return sample, item_inputs

        if "example" in resolved:
            sample = resolved["example"]
        elif "default" in resolved:
            sample = resolved["default"]
        elif isinstance(resolved.get("enum"), list) and resolved["enum"]:
            sample = resolved["enum"][0]
        elif schema_type in ("integer", "number"):
            sample = 1 if schema_type == "integer" else 1.0
        elif schema_type == "boolean":
            sample = True
        else:
            sample = "scanner-test"

        if sensitive_path:
            sample = ""
        elif isinstance(sample, (dict, list)):
            sample = self._redact_sensitive_schema_values(sample)

        if path:
            inputs = [{
                "name": ".".join(str(part) for part in path),
                "type": "api_json",
                "in": "body",
                "json_path": list(path),
                "value": sample,
            }]
        else:
            inputs = []
        return sample, inputs

    def _parse_api_spec(self, content: str, spec_url: str, content_type: str):
        """Parse OpenAPI/Swagger paths into typed, testable API input points."""
        try:
            spec_data = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            if not yaml:
                return
            try:
                spec_data = yaml.safe_load(content)
            except yaml.YAMLError:
                return

        if not isinstance(spec_data, dict):
            self.logger.debug("Could not parse API specification object from %s", spec_url)
            return

        paths = spec_data.get("paths", {})
        if not isinstance(paths, dict):
            return

        self.logger.info("Parsing %d API paths from %s", len(paths), spec_url)
        new_urls, new_forms = set(), []
        base_path = spec_data.get("basePath", "")
        servers = spec_data.get("servers", [])
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            server_path = servers[0].get("url", "")
            if isinstance(server_path, str) and server_path.startswith("/"):
                base_path = server_path

        allowed_methods = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
        for path, path_item in paths.items():
            if not isinstance(path, str) or not isinstance(path_item, dict):
                continue

            full_path_url = urljoin(self.context.target_url, f"{base_path}{path}")
            if not self.context.is_in_scope(full_path_url):
                self.logger.debug("Skipping out-of-scope API path from specification: %s", full_path_url)
                continue
            new_urls.add(full_path_url)

            path_parameters = path_item.get("parameters", [])
            if not isinstance(path_parameters, list):
                path_parameters = []

            for method_name, details in path_item.items():
                method = str(method_name).lower()
                if method not in allowed_methods or not isinstance(details, dict):
                    continue

                merged_parameters = {}
                operation_parameters = details.get("parameters", [])
                if not isinstance(operation_parameters, list):
                    operation_parameters = []
                for raw_parameter in path_parameters + operation_parameters:
                    parameter = self._resolve_local_ref(raw_parameter, spec_data)
                    if not isinstance(parameter, dict) or not parameter.get("name"):
                        continue
                    location = str(parameter.get("in", "query")).lower()
                    if location not in {"query", "path", "header", "cookie"}:
                        continue
                    key = (str(parameter["name"]), location)
                    merged_parameters[key] = parameter

                inputs = []
                for (name, location), parameter in merged_parameters.items():
                    parameter_schema = self._resolve_local_ref(parameter.get("schema", {}), spec_data)
                    value = parameter.get(
                        "example",
                        parameter.get(
                            "default",
                            parameter_schema.get("example", parameter_schema.get("default", "")),
                        ),
                    )
                    if self._is_sensitive_input_name(name):
                        value = ""
                    inputs.append({
                        "name": name,
                        "type": "api_parameter",
                        "in": location,
                        "value": value,
                        "required": bool(parameter.get("required", False)),
                        "style": parameter.get("style"),
                    })

                body_variants = []
                request_body = self._resolve_local_ref(details.get("requestBody", {}), spec_data)
                media_definitions = request_body.get("content", {}) if isinstance(request_body, dict) else {}
                if isinstance(media_definitions, dict):
                    for media_type, media_data in media_definitions.items():
                        if not isinstance(media_data, dict):
                            continue
                        media = str(media_type).lower()
                        if "json" in media:
                            body_template, body_inputs = self._build_json_schema_sample(
                                media_data.get("schema", {}), spec_data
                            )
                            if not isinstance(body_template, (dict, list)):
                                body_template = {}
                            body_variants.append({
                                "content_type": "json",
                                "body_content_type": media_type,
                                "body_template": body_template,
                                "body_inputs": body_inputs,
                            })
                        elif "xml" in media:
                            body_variants.append({
                                "content_type": "xml",
                                "body_content_type": media_type,
                                "body_template": "",
                                "body_inputs": [{
                                    "name": "xml_body",
                                    "type": "api_xml_body",
                                    "in": "body",
                                    "value": "",
                                }],
                            })
                        elif "x-www-form-urlencoded" in media or "multipart/form-data" in media:
                            body_variants.append({
                                "content_type": "form",
                                "body_content_type": media_type,
                                "body_template": {},
                                "body_inputs": [],
                            })

                if not body_variants:
                    for raw_parameter in operation_parameters:
                        parameter = self._resolve_local_ref(raw_parameter, spec_data)
                        if not isinstance(parameter, dict) or parameter.get("in") != "body":
                            continue
                        body_template, body_inputs = self._build_json_schema_sample(
                            parameter.get("schema", {}), spec_data
                        )
                        body_variants.append({
                            "content_type": "json",
                            "body_content_type": "application/json",
                            "body_template": body_template if isinstance(body_template, (dict, list)) else {},
                            "body_inputs": body_inputs,
                        })

                if not body_variants:
                    body_variants = [{
                        "content_type": "form",
                        "body_content_type": "application/x-www-form-urlencoded",
                        "body_template": {},
                        "body_inputs": [],
                    }]

                for body_variant in body_variants:
                    new_forms.append({
                        "url": full_path_url,
                        "method": method,
                        "inputs": inputs + body_variant["body_inputs"],
                        "source": f"API Spec: {spec_url}",
                        "content_type": body_variant["content_type"],
                        "body_content_type": body_variant["body_content_type"],
                        "body_template": body_variant["body_template"],
                    })

        if new_urls or new_forms:
            self.context.merge_discovery_results(urls=new_urls, forms=new_forms)

            operation_methods = sorted({
                str(form.get("method", "get")).upper()
                for form in new_forms
            })
            unique_operations = {
                (str(form.get("url", "")), str(form.get("method", "get")).upper())
                for form in new_forms
            }
            contract_record = {
                "kind": "openapi",
                "document_url": spec_url,
                "version": str(spec_data.get("openapi") or spec_data.get("swagger") or "unknown")[:24],
                "path_count": len(paths),
                "operation_count": len(unique_operations),
                "methods": operation_methods,
                "scoped_endpoint_count": len(new_urls),
                "remote_references_fetched": 0,
            }
            with self._data_lock:
                inventory = self.context.get_shared_data("openapi_contract_inventory", [])
                if not isinstance(inventory, list):
                    inventory = []
                if not any(item.get("document_url") == spec_url for item in inventory if isinstance(item, dict)):
                    inventory.append(contract_record)
                self.context.set_shared_data("openapi_contract_inventory", inventory)

            self.logger.info(
                "Added %d API URLs and %d typed API operations to scan context.",
                len(new_urls), len(new_forms),
            )

