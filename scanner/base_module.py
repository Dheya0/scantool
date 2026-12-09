# /scanner/base_module.py

import logging
from urllib.parse import urlparse, urljoin, parse_qs, urlunparse, urlencode, quote
from copy import deepcopy
import requests
from typing import List, Dict, Any, Optional
from .scan_context import ScanContext
from .oob_client import InteractshClient


def got_response(resp) -> bool:
    """
    [فحص 2026-12 — نتيجة C4] "هل وصلتنا استجابة HTTP فعلية؟"
    `if response:` على كائن requests.Response تساوي status<400، فكانت الثغرات
    التي يردّ خادمها 5xx تُفوَّت، والأخطاء 4xx تتخفى. استخدم هذه الدالة بدلاً من الحقيقة المنطقية.
    """
    return resp is not None


class OOBInteractionManager:
    """
    يدير تفاعلات Out-of-Band (OAST) عبر خادم Interactsh حقيقي.

    [فحص 2026-12 — نتيجة C3] كانت check_interaction تعيد نتيجة عشوائية 50% دون أي
    اتصال (ثغرات وهمية ضخمة). الآن: عميل interactsh فعلي، وعند فشل التسجيل تبقى
    الوحدة معطلة بأمانة (False دائماً) — لا نتائج مختلقة إطلاقاً.
    """

    def __init__(self, oob_server_url: str):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.enabled = False
        self._client = None

        server = (oob_server_url or "").strip()
        if not server:
            self.logger.warning("OOB manager created without a server URL; OOB checks are disabled (honest mode).")
            return

        if "://" not in server:
            server = "https://" + server

        self._client = InteractshClient(server, logger=self.logger)
        # [فحص 2026-12] اختبار ذاتي إلزامي: التسجيل وحده لا يكفي — يجب إثبات أن التفاعلات
        # تصل فعلاً (DNS/الشبكة قد تكون مفلترة) وإلا يُعطَّل OOB بأمانة.
        if self._client.register() and self._client.self_test():
            self.enabled = True
            self.logger.info(f"OOB manager active (interactsh, self-tested): *.{self._client.correlation_domain}")
        else:
            self.logger.warning(
                f"OOB disabled (honest mode): server '{server}' registered but interactions were not "
                f"retrievable (DNS/network filtering or server-side issue). No OOB findings will be reported.")

    def generate_payload_url(self, prefix: str, param: str, base_payload: str = None) -> tuple[str, str]:
        """
        ينشئ معرف تفاعل فريد ويعيد (معرف_التفاعل, نطاق_التفاعل).
        - بدون base_payload: يعاد اسم المضيف وحده (الوحدات تبني عليه http://...).
        - مع base_payload: يُستبدل {{oob_domain}} داخل النص الممرر.
        """
        if not self.enabled:
            return "oob-disabled", "oob-disabled.invalid"
        unique, host = self._client.new_interaction(prefix, param)
        if base_payload:
            host = base_payload.replace("{{oob_domain}}", host)
        return unique, host

    def check_interaction(self, interaction_id: str) -> bool:
        """يتحقق من وصول تفاعل DNS/HTTP فعلي لهذا المعرف عبر خادم interactsh."""
        if not self.enabled or interaction_id == "oob-disabled":
            return False
        return self._client.poll_for(interaction_id)


class ScannerModule:
    """
    [النسخة النهائية]
    الكلاس الأساسي لجميع وحدات الفحص. يعتمد على ScanContext لفك الارتباط (Decoupling)
    وتوفير واجهة نظيفة ومحدودة للوصول إلى وظائف المحرك الأساسي.
    """
    PHASE: int = 4  # المرحلة الافتراضية هي الهجوم

    def __init__(self, context: ScanContext):
        """
        تغيير معماري: بدلاً من استقبال المحرك الكامل (scanner_core)،
        تستقبل الوحدة الآن كائن ScanContext الذي يوفر فقط ما تحتاجه.
        """
        self.context = context
        self.logger = logging.getLogger(self.__class__.__name__)

    def run(self):
        """يجب على كل وحدة تنفيذ هذه الدالة."""
        raise NotImplementedError("Each module must implement the 'run' method.")

    # --- وظائف مساعدة مشتركة لوحدات الحقن ---

    def _collect_injection_points(self) -> List[Dict[str, Any]]:
        """Collect query, path, header, cookie, form and JSON-body input points."""
        points, seen_keys = [], set()

        def add_point(point):
            context = point.get("context", {})
            json_path = tuple(context.get("json_path", ()))
            key = (
                str(point.get("url", "")),
                str(point.get("method", "get")).lower(),
                str(point.get("param", "")),
                str(point.get("input_location", "query")),
                json_path,
            )
            if key not in seen_keys:
                points.append(point)
                seen_keys.add(key)

        # 1. URL query-string inputs.
        for url in list(self.context.get_shared_data("urls_found", set()) or set()):
            if not isinstance(url, str) or "?" not in url:
                continue
            parsed = urlparse(url)
            params = parse_qs(parsed.query, keep_blank_values=True)
            for param_name in params:
                add_point({
                    "url": url,
                    "method": "get",
                    "param": param_name,
                    "input_location": "query",
                    "body_kind": "none",
                    "context": {"params": params, "inputs": []},
                })

        # 2. HTML/OpenAPI metadata plus browser request bodies held only in worker memory.
        persisted_forms = list(self.context.get_shared_data("forms_found", []) or [])
        public_forms = [
            item for item in persisted_forms
            if not (isinstance(item, dict) and item.get("source") == "browser_network")
        ]
        transient_browser_forms = list(getattr(self.context, "browser_replay_forms", []) or [])
        for form in public_forms + transient_browser_forms:
            if not isinstance(form, dict) or not form.get("url"):
                continue
            method = str(form.get("method", "get")).lower()
            if method not in {"get", "post", "put", "patch", "delete", "options", "head"}:
                continue
            form_url = str(form["url"])
            parsed = urlparse(form_url)
            inputs = form.get("inputs", [])
            if not isinstance(inputs, list):
                continue

            content_type = str(form.get("content_type", "form")).lower()
            if content_type == "xml":
                # XML request bodies are handled by XML-aware modules (e.g. XXE).
                # Still allow query/path/header/cookie parameters from the operation.
                body_kind = "xml"
            elif content_type == "json":
                body_kind = "json"
            else:
                body_kind = "form"

            params = parse_qs(parsed.query, keep_blank_values=True)
            operation_metadata = form.get("operation", {})
            if not isinstance(operation_metadata, dict):
                operation_metadata = {}
            operation_type = str(
                form.get("operation_type")
                or form.get("graphql_operation")
                or operation_metadata.get("operation_type")
                or operation_metadata.get("type")
                or ""
            ).strip().lower()
            explicit_read_only = bool(
                form.get("read_only") is True
                or form.get("x-read-only") is True
                or operation_metadata.get("read_only") is True
                or operation_metadata.get("x-read-only") is True
                or operation_type == "query"
            )
            common_context = {
                "inputs": inputs,
                "params": params,
                "body_template": deepcopy(form.get("body_template", {})),
                "body_content_type": form.get("body_content_type", ""),
                "content_type": content_type,
                "source": form.get("source", "crawler_or_api_discovery"),
                "operation_id": form.get("operation_id") or operation_metadata.get("operationId"),
                "operation_summary": form.get("summary") or operation_metadata.get("summary"),
                "operation_type": operation_type or None,
                "read_only": explicit_read_only,
            }

            for field in inputs:
                if not isinstance(field, dict):
                    continue
                param_name = field.get("name")
                if not isinstance(param_name, str) or not param_name:
                    continue

                field_type = str(field.get("type", "")).lower()
                location = str(field.get("in") or ("query" if method == "get" else "body")).lower()
                if field_type == "api_xml_body" or location == "body" and body_kind == "xml":
                    continue
                if location not in {"query", "path", "header", "cookie", "body"}:
                    continue

                field_context = dict(common_context)
                if field.get("json_path") is not None:
                    field_context["json_path"] = field["json_path"]
                field_context["field"] = field
                add_point({
                    "url": form_url,
                    "method": method,
                    "param": param_name,
                    "input_location": location,
                    "body_kind": body_kind,
                    "is_json": body_kind == "json",
                    "context": field_context,
                })

        return points

    @staticmethod
    def _get_nested_value(value, path):
        current = value
        try:
            for part in path:
                current = current[part]
            return current
        except (KeyError, IndexError, TypeError):
            return ""

    @staticmethod
    def _set_nested_value(value, path, replacement):
        """Set one JSON leaf while bounding untrusted path depth and array growth."""
        max_depth = 16
        max_array_index = 32
        if not isinstance(path, (list, tuple)) or not path or len(path) > max_depth:
            raise ValueError("JSON input path must contain between 1 and 16 components")

        for part in path:
            if (
                isinstance(part, bool)
                or not isinstance(part, (str, int))
                or not str(part)
                or len(str(part)) > 100
                or isinstance(part, int) and (part < 0 or part > max_array_index)
            ):
                raise ValueError("JSON input path contains an invalid component")

        def array_index(part):
            if isinstance(part, bool):
                raise ValueError("Boolean values are not JSON array indexes")
            if isinstance(part, int):
                index = part
            elif isinstance(part, str) and part.isdecimal() and len(part) <= 2:
                index = int(part)
            else:
                raise ValueError("JSON array indexes must be bounded non-negative integers")
            if index < 0 or index > max_array_index:
                raise ValueError("JSON array index exceeds the assessment limit")
            return index

        current = value
        for index, part in enumerate(path[:-1]):
            next_part = path[index + 1]
            next_is_index = (
                isinstance(next_part, int)
                or isinstance(next_part, str) and next_part.isdecimal()
            )
            if isinstance(current, list):
                list_index = array_index(part)
                while len(current) <= list_index:
                    current.append([] if next_is_index else {})
                if current[list_index] is None:
                    current[list_index] = [] if next_is_index else {}
                current = current[list_index]
            elif isinstance(current, dict):
                key = str(part)
                if key not in current or current[key] is None:
                    current[key] = [] if next_is_index else {}
                current = current[key]
            else:
                raise TypeError("JSON path traverses a non-container value")

        leaf = path[-1]
        if isinstance(current, list):
            list_index = array_index(leaf)
            while len(current) <= list_index:
                current.append(None)
            current[list_index] = replacement
        elif isinstance(current, dict):
            current[str(leaf)] = replacement
        else:
            raise TypeError("JSON path target is not a container")

    def _baseline_value(self, point: dict) -> Any:
        """Return the original value and primitive type for a specific input point."""
        context = point.get("context", {})
        location = point.get("input_location", "query")
        if location == "query":
            value = context.get("params", {}).get(point["param"], [""])
            return value[0] if isinstance(value, list) and value else value
        if location == "body" and point.get("body_kind") == "json":
            field = context.get("field", {})
            field = field if isinstance(field, dict) else {}
            path = (
                context.get("json_path")
                or field.get("json_path")
                or point.get("json_path")
                or [point.get("param")]
            )
            value = self._get_nested_value(context.get("body_template", {}), path)
            if value == "":
                value = field.get("value", "")
            # Preserve JSON null, booleans, numbers, arrays and objects. Converting
            # everything to text hides type-confusion behavior and changes baselines.
            return value
        field = context.get("field", {})
        if isinstance(field, dict):
            value = field.get("value", "")
            return "" if value is None else str(value)
        return ""

    def _send_payload(self, point: dict, payload: str) -> tuple[Optional[requests.Response], str]:
        """Send a payload through the correct API input location and body encoding."""
        url = point["url"]
        method = str(point.get("method", "get")).lower()
        param = point["param"]
        context = point.get("context", {})
        location = point.get("input_location", "query")
        body_kind = point.get("body_kind", "form")
        test_url = url

        try:
            request_kwargs = {}
            if location == "path":
                encoded = quote(str(payload), safe="")
                placeholder = "{" + param + "}"
                if placeholder not in test_url:
                    return None, test_url
                test_url = test_url.replace(placeholder, encoded)

            elif location == "query":
                params = deepcopy(context.get("params", {}))
                params[param] = [payload]
                test_url = urlunparse(urlparse(url)._replace(
                    query=urlencode(params, doseq=True)
                ))

            elif location == "header":
                headers = {}
                headers[param] = payload
                request_kwargs["headers"] = headers

            elif location == "cookie":
                request_kwargs["cookies"] = {param: payload}

            # Preserve the operation's declared body while probing another input location.
            if body_kind == "json":
                body = deepcopy(context.get("body_template", {}))
                if location == "body":
                    json_path = context.get("json_path") or [param]
                    self._set_nested_value(body, json_path, payload)
                content_type = context.get("body_content_type") or "application/json"
                request_kwargs["json"] = body
                headers = dict(request_kwargs.get("headers", {}))
                headers.setdefault("Content-Type", content_type)
                request_kwargs["headers"] = headers

            elif body_kind == "xml":
                if location == "body":
                    request_kwargs["data"] = payload
                    request_kwargs["headers"] = {
                        **request_kwargs.get("headers", {}),
                        "Content-Type": context.get("body_content_type") or "application/xml",
                    }

            elif body_kind == "form" and method != "get":
                data = {}
                for field in context.get("inputs", []):
                    if not isinstance(field, dict):
                        continue
                    field_name = field.get("name")
                    field_location = str(field.get("in") or "body").lower()
                    field_type = str(field.get("type", "")).lower()
                    if (
                        not field_name
                        or field_location != "body"
                        or field_type in {"api_json", "api_xml_body"}
                        or field.get("type") == "file"
                    ):
                        continue
                    value = field.get("value")
                    if value in (None, ""):
                        value = "test-value"
                    data[field_name] = value
                if location == "body":
                    data[param] = payload
                if data:
                    request_kwargs["data"] = data

            if context.get("assessment_read_only"):
                # Legacy route-hint classification for ordinary assessment profiles.
                request_kwargs["assessment_read_only"] = True
            operation = context.get("operation", {})
            operation = operation if isinstance(operation, dict) else {}
            field_metadata = context.get("field", {})
            field_metadata = field_metadata if isinstance(field_metadata, dict) else {}
            headers_metadata = context.get("headers", {})
            headers_metadata = headers_metadata if isinstance(headers_metadata, dict) else {}
            operation_type = str(
                context.get("operation_type")
                or context.get("graphql_operation")
                or operation.get("operation_type")
                or operation.get("type")
                or ""
            ).strip().casefold()
            explicit_read_only = (
                context.get("read_only") is True
                or context.get("x-read-only") is True
                or operation.get("read_only") is True
                or operation.get("x-read-only") is True
                or field_metadata.get("read_only") is True
                or any(
                    str(value).strip().casefold() == "true"
                    for key, value in headers_metadata.items()
                    if str(key).strip().casefold() == "x-read-only"
                )
                or operation_type in {"query", "read", "read_only", "readonly"}
            )
            if explicit_read_only:
                request_kwargs["assessment_read_only_explicit"] = True
            if context.get("assessment_probe_kind"):
                # Forward a narrowly validated assessment intent to the central
                # request policy; the policy removes it before requests.Session.
                request_kwargs["assessment_probe_kind"] = context["assessment_probe_kind"]
            if context.get("assessment_oast_host"):
                request_kwargs["assessment_oast_host"] = context["assessment_oast_host"]
            if context.get("allow_redirects") is not None:
                request_kwargs["allow_redirects"] = bool(context["allow_redirects"])

            response = self.context.make_request(method, test_url, **request_kwargs)
            return response, test_url
        except Exception as e:
            self.logger.debug("HTTP request failed during payload injection: %s", e)
            return None, test_url
