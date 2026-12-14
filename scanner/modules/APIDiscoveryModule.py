# /scanner/modules/APIDiscoveryModule.py

import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin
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

        self.max_workers = int(self.context.options.get('thread_count', 20))
        # [مهم] قفل محلي لحماية قوائم البيانات المشتركة أثناء التحديث المتوازي
        self._data_lock = threading.Lock()

    def _safe_discovery_url(self, url: str, base_url: str | None = None):
        normalizer = getattr(self.context, "normalize_discovery_url", None)
        if callable(normalizer):
            return normalizer(url, base_url or self.context.target_url)
        try:
            candidate = urljoin(base_url or self.context.target_url, str(url or ""))
            checker = getattr(self.context, "is_in_scope", None)
            if callable(checker):
                return candidate if checker(candidate) else None
            return None
        except Exception:
            return None

    def run(self):
        self.logger.info("Starting concurrent API specification discovery...")

        urls_to_check = [urljoin(self.context.target_url, path) for path in self.common_api_paths]

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # استخدام map لتطبيق الدالة بشكل متوازٍ
            executor.map(self._check_api_path, urls_to_check)

        self.logger.info("API Discovery module finished.")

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

    def _contract_schema(self, schema, document, depth=0, seen=None):
        """Project only validation-relevant OpenAPI schema metadata, never examples or values."""
        if depth > 5 or not isinstance(schema, dict):
            return {}
        resolved = self._resolve_local_ref(schema, document, seen)
        if not isinstance(resolved, dict) or not resolved:
            resolved = schema
        seen = set(seen or ())
        reference = schema.get("$ref")
        if reference:
            if reference in seen:
                return {}
            seen.add(reference)

        allowed = (
            "type", "format", "minimum", "maximum", "exclusiveMinimum",
            "exclusiveMaximum", "multipleOf", "minLength", "maxLength",
            "pattern", "minItems", "maxItems", "uniqueItems", "minProperties",
            "maxProperties", "nullable", "readOnly", "writeOnly",
            "additionalProperties",
        )
        output = {}
        schema_type = resolved.get("type")
        if isinstance(schema_type, str) and schema_type in {
            "object", "array", "string", "integer", "number", "boolean"
        }:
            output["type"] = schema_type
        elif isinstance(schema_type, list):
            types = [
                item for item in schema_type
                if isinstance(item, str) and item in {
                    "object", "array", "string", "integer", "number", "boolean", "null"
                }
            ][:6]
            if types:
                output["type"] = types

        for key in allowed:
            if key == "type" or key not in resolved:
                continue
            value = resolved.get(key)
            if key == "pattern":
                if isinstance(value, str) and len(value) <= 160:
                    output[key] = value
            elif key == "format":
                if isinstance(value, str):
                    output[key] = re.sub(r"[^A-Za-z0-9_.-]", "", value)[:48]
            elif key == "additionalProperties":
                if isinstance(value, bool):
                    output[key] = value
                elif isinstance(value, dict):
                    output[key] = self._contract_schema(value, document, depth + 1, seen)
            elif isinstance(value, bool):
                output[key] = value
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                if abs(value) < 10**12:
                    output[key] = value

        enum = resolved.get("enum")
        if isinstance(enum, list):
            output["enum_count"] = min(len(enum), 100)
            output["enum_value_sha256"] = [
                hashlib.sha256(
                    json.dumps(
                        item, ensure_ascii=False, sort_keys=True,
                        separators=(",", ":"), default=str,
                    ).encode("utf-8", "replace")
                ).hexdigest()
                for item in enum[:50]
            ]

        required = resolved.get("required")
        if isinstance(required, list):
            output["required"] = [
                str(name)[:80]
                for name in required[:50]
                if isinstance(name, str) and name
                and not self._is_sensitive_input_name(name)
            ]

        properties = resolved.get("properties")
        if isinstance(properties, dict):
            clean_properties = {}
            for name, child in list(properties.items())[:50]:
                if (
                    not isinstance(name, str)
                    or not name
                    or self._is_sensitive_input_name(name)
                    or not isinstance(child, dict)
                ):
                    continue
                clean_properties[name[:80]] = self._contract_schema(
                    child, document, depth + 1, seen
                )
            if clean_properties:
                output["properties"] = clean_properties

        items = resolved.get("items")
        if isinstance(items, dict):
            output["items"] = self._contract_schema(
                items, document, depth + 1, seen
            )

        for composition_key in ("oneOf", "anyOf", "allOf"):
            branches = resolved.get(composition_key)
            if isinstance(branches, list):
                output[composition_key] = [
                    self._contract_schema(item, document, depth + 1, seen)
                    for item in branches[:8] if isinstance(item, dict)
                ]
        return output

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
            return body, inputs

        if schema_type == "array" or "items" in resolved:
            item_value, item_inputs = self._build_json_schema_sample(
                resolved.get("items", {}), document, path + (0,), depth + 1, seen
            )
            minimum_items = resolved.get("minItems", 0)
            try:
                minimum_items = max(0, min(int(minimum_items), 3))
            except (TypeError, ValueError, OverflowError):
                minimum_items = 0
            # Produce one bounded representative item even when minItems is absent.
            # This keeps existing JSON body structure while sensitive item fields
            # remain blank rather than replaying examples/defaults.
            sample_count = max(1, minimum_items) if item_value is not None else 0
            sample = [item_value for _ in range(min(sample_count, 3))]
            return sample, item_inputs

        if schema_type in ("integer", "number"):
            sample = resolved.get("minimum", 1)
            try:
                sample = int(sample) if schema_type == "integer" else float(sample)
            except (TypeError, ValueError, OverflowError):
                sample = 1 if schema_type == "integer" else 1.0
        elif schema_type == "boolean":
            sample = True
        elif schema_type == "string":
            enum_values = resolved.get("enum")
            if (
                isinstance(enum_values, list)
                and enum_values
                and not sensitive_path
                and isinstance(enum_values[0], (str, int, float, bool))
                and not isinstance(enum_values[0], (dict, list))
                and len(str(enum_values[0])) <= 128
            ):
                # An enum member is a declared allowed value, not an example or
                # a default. It provides a valid representative for the contract.
                sample = enum_values[0]
            else:
                sample = None
            minimum_length = resolved.get("minLength", 0)
            try:
                minimum_length = max(0, min(int(minimum_length), 64))
            except (TypeError, ValueError, OverflowError):
                minimum_length = 0
            maximum_length = resolved.get("maxLength", 64)
            try:
                maximum_length = max(1, min(int(maximum_length), 128))
            except (TypeError, ValueError, OverflowError):
                maximum_length = 64
            synthetic_string = ("esscan-test" + ("x" * 64))[:max(1, min(maximum_length, max(11, minimum_length)))]
            if sample is None:
                sample = synthetic_string
            elif isinstance(sample, str):
                sample = sample[:maximum_length]
        elif schema_type == "array":
            sample = []
        elif schema_type == "object":
            sample = {}
        else:
            sample = "esscan-test"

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

        safe_spec_url = self._safe_discovery_url(spec_url)
        if not safe_spec_url:
            return

        paths = spec_data.get("paths", {})
        if not isinstance(paths, dict):
            return

        self.logger.info("Parsing %d API paths from %s", len(paths), spec_url)
        new_urls, new_forms, api_routes = set(), [], []
        server_bases = []
        swagger_base_path = spec_data.get("basePath", "")
        servers = spec_data.get("servers", [])

        if isinstance(servers, list):
            for server in servers[:10]:
                if not isinstance(server, dict):
                    continue
                server_url = server.get("url", "")
                if not isinstance(server_url, str) or not server_url.strip():
                    continue
                variables = server.get("variables", {})
                if isinstance(variables, dict):
                    for variable_name, variable in list(variables.items())[:40]:
                        if not isinstance(variable, dict):
                            continue
                        default = variable.get("default")
                        if isinstance(default, (str, int, float)):
                            server_url = server_url.replace(
                                "{" + str(variable_name) + "}", str(default)[:120]
                            )
                resolved_server = self._safe_discovery_url(server_url, spec_url)
                if resolved_server:
                    server_bases.append(resolved_server.rstrip("/") + "/")

        if not server_bases:
            if isinstance(swagger_base_path, str) and swagger_base_path.strip():
                swagger_base = self._safe_discovery_url(
                    swagger_base_path.strip("/") + "/", self.context.target_url
                )
                if swagger_base:
                    server_bases = [swagger_base.rstrip("/") + "/"]
            if not server_bases:
                target_parts = urljoin(self.context.target_url, "/")
                safe_target = self._safe_discovery_url(target_parts, spec_url)
                if safe_target:
                    server_bases = [safe_target.rstrip("/") + "/"]
        server_bases = list(dict.fromkeys(server_bases))[:10]

        allowed_methods = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
        for path, path_item in paths.items():
            if not isinstance(path, str) or not isinstance(path_item, dict):
                continue

            path_parameters = path_item.get("parameters", [])
            if not isinstance(path_parameters, list):
                path_parameters = []

            for server_base in server_bases:
                full_path_url = self._safe_discovery_url(
                    urljoin(server_base, path.lstrip("/")), server_base
                )
                if not full_path_url:
                    continue
                new_urls.add(full_path_url)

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
                        if location == "formdata":
                            location = "body"
                        if location not in {"query", "path", "header", "cookie", "body"}:
                            continue
                        key = (str(parameter["name"]), location)
                        merged_parameters[key] = parameter

                    # Recover path placeholders when a specification omitted the
                    # corresponding parameter declaration.
                    for placeholder in re.findall(r"\{([^{}]+)\}", path)[:80]:
                        placeholder = str(placeholder).strip()
                        key = (placeholder, "path")
                        if (
                            placeholder and key not in merged_parameters
                            and not self._is_sensitive_input_name(placeholder)
                        ):
                            merged_parameters[key] = {
                                "name": placeholder,
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                                "x-discovery-inferred": True,
                            }

                    inputs = []
                    for (name, location), parameter in merged_parameters.items():
                        parameter_schema = self._resolve_local_ref(parameter.get("schema", {}), spec_data)
                        if not parameter_schema and isinstance(parameter.get("content"), dict):
                            media_item = next(iter(parameter["content"].values()), {})
                            if isinstance(media_item, dict):
                                parameter_schema = self._resolve_local_ref(
                                    media_item.get("schema", {}), spec_data
                                )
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
                            "type": str(parameter_schema.get("type") or parameter.get("type") or "unknown")[:40],
                            "in": location,
                            "value": value,
                            "required": bool(parameter.get("required", False)),
                            "style": parameter.get("style"),
                            "explode": parameter.get("explode"),
                            "deprecated": bool(parameter.get("deprecated", False)),
                            "format": parameter_schema.get("format", parameter.get("format", "")),
                            "schema": self._contract_schema(parameter_schema, spec_data),
                        })

                    body_variants = []
                    request_body = self._resolve_local_ref(details.get("requestBody", {}), spec_data)
                    media_definitions = request_body.get("content", {}) if isinstance(request_body, dict) else {}
                    if isinstance(media_definitions, dict):
                        for media_type, media_data in list(media_definitions.items())[:20]:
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
                                    "body_content_type": str(media_type)[:100],
                                    "body_template": body_template,
                                    "body_inputs": body_inputs,
                                })
                            elif "xml" in media:
                                body_variants.append({
                                    "content_type": "xml",
                                    "body_content_type": str(media_type)[:100],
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
                                    "body_content_type": str(media_type)[:100],
                                    "body_template": {},
                                    "body_inputs": [],
                                })

                    if not body_variants:
                        for raw_parameter in operation_parameters[:100]:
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

                    operation_id = str(details.get("operationId") or "")[:120]
                    operation_tags = [
                        str(tag)[:80] for tag in details.get("tags", [])[:20]
                        if isinstance(tag, str)
                    ] if isinstance(details.get("tags"), list) else []
                    read_only = (
                        method in {"get", "head", "options"}
                        or details.get("x-readOnly") is True
                    )
                    response_contract = {}
                    raw_responses = details.get("responses", {})
                    if isinstance(raw_responses, dict):
                        for response_code, response_data in list(raw_responses.items())[:20]:
                            if not isinstance(response_data, dict):
                                continue
                            response_content = response_data.get("content", {})
                            response_media = []
                            if isinstance(response_content, dict):
                                for response_type, media_data in list(response_content.items())[:12]:
                                    if not isinstance(media_data, dict):
                                        continue
                                    response_schema = media_data.get("schema", {})
                                    response_media.append({
                                        "content_type": str(response_type).lower()[:100],
                                        "schema": self._contract_schema(response_schema, spec_data),
                                    })
                            swagger_response_schema = response_data.get("schema")
                            if not response_media and isinstance(swagger_response_schema, dict):
                                response_media.append({
                                    "content_type": "application/json",
                                    "schema": self._contract_schema(swagger_response_schema, spec_data),
                                })
                            response_contract[str(response_code)[:16]] = {
                                "content": response_media,
                            }

                    request_body_contract = {
                        "required": bool(request_body.get("required", False))
                        if isinstance(request_body, dict) else False,
                        "content": [],
                    }
                    for variant in body_variants[:12]:
                        media_name = str(variant.get("body_content_type") or "")[:100]
                        contract_schema = {}
                        if isinstance(media_definitions, dict):
                            media_record = media_definitions.get(media_name, {})
                            if isinstance(media_record, dict):
                                contract_schema = self._contract_schema(
                                    media_record.get("schema", {}), spec_data
                                )
                        request_body_contract["content"].append({
                            "content_type": media_name,
                            "schema": contract_schema,
                        })

                    security_requirements = details.get("security", spec_data.get("security", []))
                    security_names = sorted({
                        str(name)[:100]
                        for requirement in (security_requirements if isinstance(security_requirements, list) else [])[:20]
                        if isinstance(requirement, dict)
                        for name in requirement.keys()
                        if isinstance(name, str) and name and not self._is_sensitive_input_name(name)
                    })[:20]
                    security_definitions = (
                        spec_data.get("components", {}).get("securitySchemes", {})
                        if isinstance(spec_data.get("components"), dict)
                        else spec_data.get("securityDefinitions", {})
                    )
                    security_types = sorted({
                        str(security_definitions.get(name, {}).get("type") or "")[:40]
                        for name in security_names
                        if isinstance(security_definitions, dict)
                        and isinstance(security_definitions.get(name), dict)
                        and security_definitions.get(name, {}).get("type")
                    })[:10]
                    api_contract = {
                        "kind": "openapi",
                        "version": str(spec_data.get("openapi") or spec_data.get("swagger") or "unknown")[:24],
                        "document_url": self._safe_discovery_url(spec_url),
                        "path_template": path[:500],
                        "method": method.upper(),
                        "operation_id": operation_id,
                        "parameters": [
                            {
                                "name": item.get("name", "")[:80],
                                "in": item.get("in", "")[:16],
                                "required": bool(item.get("required", False)),
                                "schema": item.get("schema", {}),
                            }
                            for item in inputs[:100]
                            if isinstance(item, dict)
                        ],
                        "request_body": request_body_contract,
                        "responses": response_contract,
                        "security_required": bool(security_names),
                        "security_schemes": security_names,
                        "security_types": security_types,
                        "read_only": read_only,
                    }

                    api_routes.append({
                        "url": full_path_url,
                        "document_url": self._safe_discovery_url(spec_url),
                        "method": method,
                        "operation_id": operation_id,
                        "operation_type": str(details.get("operationType") or "")[:24],
                        "tags": operation_tags,
                        "parameters": inputs + [
                            {
                                "name": item.get("name", ""),
                                "in": item.get("in", "body"),
                                "type": item.get("type", "string"),
                                "required": item.get("required", False),
                            }
                            for variant in body_variants
                            for item in variant.get("body_inputs", [])
                        ],
                        "source": "openapi",
                        "read_only": read_only,
                        "contract_summary": {
                            "version": api_contract["version"],
                            "response_status_codes": list(response_contract.keys())[:20],
                            "request_body_required": request_body_contract["required"],
                            "security_required": api_contract["security_required"],
                            "security_schemes": security_names,
                        },
                    })
                    for body_variant in body_variants:
                        new_forms.append({
                            "url": full_path_url,
                            "document_url": self._safe_discovery_url(spec_url),
                            "method": method,
                            "operation_id": operation_id,
                            "operation_tags": operation_tags,
                            "operation_type": str(details.get("operationType") or "")[:24],
                            "read_only": read_only,
                            "source": "openapi",
                            "inputs": inputs + body_variant["body_inputs"],
                            "content_type": body_variant["content_type"],
                            "body_content_type": body_variant["body_content_type"],
                            "body_template": body_variant["body_template"],
                            "api_contract": api_contract,
                        })

        if new_urls or new_forms:
            self.context.merge_discovery_results(urls=new_urls, forms=new_forms)
            route_merger = getattr(self.context, "merge_api_route_inventory", None)
            if callable(route_merger):
                route_merger(api_routes)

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
                "document_url": safe_spec_url,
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
                if not any(item.get("document_url") == safe_spec_url for item in inventory if isinstance(item, dict)):
                    inventory.append(contract_record)
                self.context.set_shared_data("openapi_contract_inventory", inventory)

            self.logger.info(
                "Added %d API URLs and %d typed API operations to scan context.",
                len(new_urls), len(new_forms),
            )

