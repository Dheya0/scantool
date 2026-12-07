"""Inventory-first JSON-RPC and XML-RPC metadata adapters."""
import json
import re
import xml.etree.ElementTree as ET

MAX_MESSAGE_BYTES = 256_000
MAX_BATCH_ITEMS = 100
MAX_XML_NODES = 8_000
MAX_PARAMETER_NAMES = 64
MAX_PARAMETER_DEPTH = 5
SENSITIVE = (
    "password", "passwd", "secret", "token", "authorization", "credential",
    "apikey", "privatekey", "session", "cookie", "signature", "email",
    "phone", "address", "dob", "ssn", "accesskey", "otp", "mfa",
)


def _normalized(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _sensitive(value):
    normalized = _normalized(value)
    return bool(normalized and any(part in normalized for part in SENSITIVE))


def _safe_name(value, limit=120):
    if not isinstance(value, str):
        return ""
    value = re.sub(r"[^A-Za-z0-9_.:/-]", "", value.strip())[:limit]
    return "" if not value or _sensitive(value) else value


def _bounded_text(payload):
    if isinstance(payload, bytes):
        if len(payload) > MAX_MESSAGE_BYTES:
            return None
        try:
            return payload.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None
    if isinstance(payload, str) and len(payload.encode("utf-8", errors="replace")) <= MAX_MESSAGE_BYTES:
        return payload
    return None


def _parameter_names(value, prefix="", depth=0, names=None):
    names = names if names is not None else []
    if len(names) >= MAX_PARAMETER_NAMES or depth >= MAX_PARAMETER_DEPTH:
        return names
    if isinstance(value, dict):
        for key, nested in list(value.items())[:MAX_PARAMETER_NAMES]:
            if not isinstance(key, str) or _sensitive(key):
                continue
            safe = _safe_name(key, 80)
            if not safe:
                continue
            path = f"{prefix}.{safe}" if prefix else safe
            if path not in names:
                names.append(path)
            _parameter_names(nested, path, depth + 1, names)
            if len(names) >= MAX_PARAMETER_NAMES:
                break
    elif isinstance(value, list):
        for nested in value[:MAX_PARAMETER_NAMES]:
            _parameter_names(nested, prefix, depth + 1, names)
            if len(names) >= MAX_PARAMETER_NAMES:
                break
    return names


class ProtocolAdapter:
    protocol = "unknown"
    status = "inventory_parser_available"
    execution_policy = "inventory_and_plan_only"

    def inspect(self, payload):
        raise NotImplementedError

    def build_test_plan(self, inventory=None):
        return {
            "protocol": self.protocol,
            "adapter_status": self.status,
            "execution_policy": self.execution_policy,
            "active_execution_enabled": False,
            "operator_selection_required": True,
            "candidate_checks": [],
        }

    def execute(self, *args, **kwargs):
        raise PermissionError(
            f"Active {self.protocol} execution is disabled in the inventory-first adapter engine."
        )

    def describe(self):
        return {
            "protocol": self.protocol,
            "status": self.status,
            "execution_policy": self.execution_policy,
            "message_values_persisted": False,
            "active_execution_enabled": False,
        }


class JSONRPCAdapter(ProtocolAdapter):
    """JSON-RPC 2.0 parser that never retains message values or identifiers."""

    protocol = "json-rpc"

    def _inspect_message(self, item):
        if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
            return {"message_kind": "unsupported_or_invalid", "version_valid": False}
        if isinstance(item.get("method"), str) and item.get("method"):
            params = item.get("params")
            shape = (
                "none" if params is None else
                "object" if isinstance(params, dict) else
                "array" if isinstance(params, list) else "scalar"
            )
            if "id" not in item:
                id_type = "absent"
            elif item.get("id") is None:
                id_type = "null"
            elif isinstance(item.get("id"), str):
                id_type = "string"
            elif isinstance(item.get("id"), (int, float)) and not isinstance(item.get("id"), bool):
                id_type = "number"
            else:
                id_type = "other"
            return {
                "message_kind": "request",
                "version_valid": True,
                "method": _safe_name(item.get("method")),
                "notification": "id" not in item,
                "id_present": "id" in item,
                "id_type": id_type,
                "params_shape": shape,
                "parameter_names": _parameter_names(params),
            }
        if "result" in item or "error" in item:
            error = item.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            return {
                "message_kind": "error_response" if "error" in item else "success_response",
                "version_valid": True,
                "id_present": "id" in item,
                "error_code": code if isinstance(code, int) and not isinstance(code, bool) else None,
                "error_message_retained": False,
            }
        return {"message_kind": "unsupported_or_invalid", "version_valid": False}

    def inspect(self, payload):
        text = _bounded_text(payload)
        if text is None:
            return None
        try:
            decoded = json.loads(text)
        except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
            return None
        batch = isinstance(decoded, list)
        items = decoded[:MAX_BATCH_ITEMS] if batch else [decoded]
        if not items:
            return None
        records = [self._inspect_message(item) for item in items]
        valid = sum(bool(record.get("version_valid")) for record in records)
        if valid == 0:
            return None
        return {
            "protocol": self.protocol,
            "version": "2.0",
            "message_kind": "batch" if batch else records[0]["message_kind"],
            "batch": batch,
            "message_count": len(items),
            "truncated_batch": bool(batch and len(decoded) > MAX_BATCH_ITEMS),
            "valid_message_count": valid,
            "messages": records,
            "message_values_persisted": False,
            "raw_message_persisted": False,
        }

    def build_test_plan(self, inventory=None):
        plan = super().build_test_plan(inventory)
        plan["candidate_checks"] = [
            "method_authorization_review",
            "notification_response_behavior_review",
            "batch_request_limit_review",
            "jsonrpc_version_and_error_shape_review",
        ]
        plan["reason"] = (
            "Metadata review only. No method is invoked because JSON-RPC method semantics "
            "may be state-changing or sensitive."
        )
        return plan


class XMLRPCAdapter(ProtocolAdapter):
    """XML-RPC methodCall/methodResponse parser that discards all values."""

    protocol = "xml-rpc"

    @staticmethod
    def _local(tag):
        return str(tag or "").rsplit("}", 1)[-1].split(":")[-1].lower()

    @classmethod
    def _value_type(cls, node):
        if node is None:
            return "unknown"
        for child in list(node):
            return cls._local(child.tag)[:40]
        return "string"

    @classmethod
    def _param_types(cls, node):
        if node is None:
            return []
        result = []
        for param in list(node)[:MAX_PARAMETER_NAMES]:
            if cls._local(param.tag) != "param":
                continue
            value = next((child for child in list(param) if cls._local(child.tag) == "value"), None)
            result.append(cls._value_type(value))
        return result

    @classmethod
    def _fault_member_names(cls, node):
        names = []
        if node is None:
            return names
        for member in node.iter():
            if cls._local(member.tag) != "member":
                continue
            name_node = next((child for child in list(member) if cls._local(child.tag) == "name"), None)
            safe = _safe_name("".join(name_node.itertext()) if name_node is not None else "", 80)
            if safe and safe not in names:
                names.append(safe)
            if len(names) >= MAX_PARAMETER_NAMES:
                break
        return names

    def inspect(self, payload):
        text = _bounded_text(payload)
        if text is None or re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
            return None
        try:
            root = ET.fromstring(text)
        except (ET.ParseError, ValueError, RecursionError):
            return None
        count = 0
        for _ in root.iter():
            count += 1
            if count > MAX_XML_NODES:
                return None
        root_name = self._local(root.tag)
        if root_name == "methodcall":
            method = next((child for child in list(root) if self._local(child.tag) == "methodname"), None)
            params = next((child for child in list(root) if self._local(child.tag) == "params"), None)
            types = self._param_types(params)
            return {
                "protocol": self.protocol,
                "message_kind": "request",
                "method": _safe_name("".join(method.itertext()) if method is not None else ""),
                "parameter_count": len(types),
                "parameter_types": types,
                "message_values_persisted": False,
                "raw_message_persisted": False,
            }
        if root_name == "methodresponse":
            fault = next((child for child in list(root) if self._local(child.tag) == "fault"), None)
            params = next((child for child in list(root) if self._local(child.tag) == "params"), None)
            value = next((child for child in list(fault) if self._local(child.tag) == "value"), None) if fault is not None else None
            return {
                "protocol": self.protocol,
                "message_kind": "fault_response" if fault is not None else "success_response",
                "parameter_types": self._param_types(params),
                "fault_present": fault is not None,
                "fault_struct_member_names": self._fault_member_names(value),
                "fault_values_retained": False,
                "message_values_persisted": False,
                "raw_message_persisted": False,
            }
        return None

    def build_test_plan(self, inventory=None):
        plan = super().build_test_plan(inventory)
        plan["candidate_checks"] = [
            "method_authorization_review",
            "fault_response_information_disclosure_review",
            "parameter_type_contract_review",
        ]
        plan["reason"] = "Method calls are not replayed or generated; XML-RPC operations may mutate application state."
        return plan


_ADAPTERS = {"json-rpc": JSONRPCAdapter(), "xml-rpc": XMLRPCAdapter()}


def get_protocol_adapter(protocol):
    normalized = str(protocol or "").strip().lower().replace("_", "-")
    return _ADAPTERS.get(normalized)


def describe_protocol_adapter(protocol):
    adapter = get_protocol_adapter(protocol)
    if adapter is None:
        return {
            "protocol": str(protocol or "").strip().lower(),
            "status": "no_dedicated_inventory_adapter",
            "execution_policy": "inventory_only",
            "message_values_persisted": False,
            "active_execution_enabled": False,
        }
    return adapter.describe()


def build_protocol_test_plan(protocol, inventory=None):
    adapter = get_protocol_adapter(protocol)
    if adapter is None:
        return {
            "protocol": str(protocol or "").strip().lower(),
            "adapter_status": "unavailable",
            "execution_policy": "inventory_only",
            "active_execution_enabled": False,
            "operator_selection_required": True,
            "candidate_checks": [],
        }
    return adapter.build_test_plan(inventory)
