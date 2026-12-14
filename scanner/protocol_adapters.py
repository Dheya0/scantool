"""Inventory-first JSON-RPC, XML-RPC, gRPC, and gRPC-Web metadata adapters."""
import base64
import binascii
import hashlib
import json
import re
import xml.etree.ElementTree as ET

MAX_MESSAGE_BYTES = 256_000
MAX_BATCH_ITEMS = 100
MAX_XML_NODES = 8_000
MAX_PARAMETER_NAMES = 64
MAX_PARAMETER_DEPTH = 5
MAX_GRPC_FRAMES = 100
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


def _valid_read_only_rpc_method(method_name: object, options: dict) -> bool:
    if options.get("protocol_active_test_authorized") is not True:
        return False
    name = str(method_name or "").strip()
    allowlist = options.get("protocol_read_only_methods", [])
    if not isinstance(allowlist, (list, tuple, set)) or name not in allowlist:
        return False
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{1,119}", name) or _sensitive(name):
        return False
    action_tokens = {
        "create", "update", "delete", "remove", "destroy", "transfer",
        "purchase", "reset", "submit", "write", "set", "grant", "revoke",
        "execute", "run", "publish", "mutate", "invoke",
    }
    tokens = set(re.findall(r"[A-Za-z0-9]+", name.casefold()))
    return not bool(tokens.intersection(action_tokens))


def _execute_scoped_read_only_rpc(
    context, endpoint: str, method_name: str, options: dict,
    request_body: dict | None = None, raw_body: str | None = None,
    session=None,
):
    """Use the scanner's central scoped POST gate for one parameterless RPC call."""
    from urllib.parse import urlsplit
    from .safe_assessment import (
        is_critical_route_active_test_allowed,
        is_stateful_request_target,
    )

    if not _valid_read_only_rpc_method(method_name, options):
        raise PermissionError("An exact explicitly authorized read-only RPC method is required.")
    try:
        parsed = urlsplit(str(endpoint or ""))
    except (TypeError, ValueError):
        raise PermissionError("The RPC endpoint is invalid.")
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or is_stateful_request_target(endpoint)
        or not is_critical_route_active_test_allowed(endpoint, options)
        or not context.is_in_scope(endpoint)
    ):
        raise PermissionError("The RPC endpoint is outside the approved read-only scope.")

    kwargs = {
        "headers": {"Content-Type": "application/json" if request_body is not None else "text/xml"},
        "timeout": 8,
        "allow_redirects": False,
        "assessment_read_only": True,
        "assessment_read_only_explicit": True,
    }
    if request_body is not None:
        kwargs["json"] = request_body
    else:
        kwargs["data"] = raw_body or ""

    if session is None:
        response = context.make_request("POST", endpoint, observe_passive=False, **kwargs)
    else:
        response = context.make_scoped_session_request(
            session, "POST", endpoint, **kwargs
        )
    if response is None:
        return {
            "request_sent": False,
            "request_status": "blocked_or_unavailable",
            "response_status": None,
            "response_hash": None,
            "response_inventory": None,
        }
    body = getattr(response, "content", None)
    if not isinstance(body, (bytes, bytearray)):
        body = str(getattr(response, "text", "") or "").encode("utf-8", "replace")
    response_hash = hashlib.sha256(bytes(body)[:MAX_MESSAGE_BYTES]).hexdigest()
    return {
        "request_sent": True,
        "request_status": "response_received",
        "response_status": int(getattr(response, "status_code", 0) or 0),
        "response_hash": response_hash,
        "response_inventory": None,
        "_response": response,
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

    def execute_read_only(
        self, context, endpoint: str, method_name: str, options: dict | None = None,
        *, session=None, request_id="esscan-rpc",
    ):
        options = options if isinstance(options, dict) else {}
        result = _execute_scoped_read_only_rpc(
            context, endpoint, method_name, options,
            request_body={
                "jsonrpc": "2.0",
                "method": method_name,
                "params": {},
                "id": str(request_id)[:64],
            },
            session=session,
        )
        response = result.pop("_response", None)
        if response is not None:
            payload = getattr(response, "content", None)
            if not isinstance(payload, (bytes, bytearray)):
                payload = str(getattr(response, "text", "") or "")
            result["response_inventory"] = self.inspect(payload)
        result["protocol"] = self.protocol
        result["method"] = _safe_name(method_name)
        result["parameters_sent"] = 0
        result["request_values_persisted"] = False
        return result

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

    def execute_read_only(
        self, context, endpoint: str, method_name: str, options: dict | None = None,
        *, session=None,
    ):
        from xml.sax.saxutils import escape
        options = options if isinstance(options, dict) else {}
        xml_body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<methodCall><methodName>' + escape(str(method_name)) +
            '</methodName><params/></methodCall>'
        )
        result = _execute_scoped_read_only_rpc(
            context, endpoint, method_name, options,
            raw_body=xml_body,
            session=session,
        )
        response = result.pop("_response", None)
        if response is not None:
            payload = getattr(response, "content", None)
            if not isinstance(payload, (bytes, bytearray)):
                payload = str(getattr(response, "text", "") or "")
            result["response_inventory"] = self.inspect(payload)
        result["protocol"] = self.protocol
        result["method"] = _safe_name(method_name)
        result["parameters_sent"] = 0
        result["request_values_persisted"] = False
        return result

    def build_test_plan(self, inventory=None):
        plan = super().build_test_plan(inventory)
        plan["candidate_checks"] = [
            "method_authorization_review",
            "fault_response_information_disclosure_review",
            "parameter_type_contract_review",
        ]
        plan["reason"] = "Method calls are not replayed or generated; XML-RPC operations may mutate application state."
        return plan



def _bounded_bytes(payload):
    if isinstance(payload, bytes):
        return payload if len(payload) <= MAX_MESSAGE_BYTES else None
    if isinstance(payload, bytearray):
        return bytes(payload) if len(payload) <= MAX_MESSAGE_BYTES else None
    if isinstance(payload, str):
        try:
            encoded = payload.encode("utf-8")
        except UnicodeError:
            return None
        return encoded if len(encoded) <= MAX_MESSAGE_BYTES else None
    return None


def _grpc_trailer_names(payload):
    names = []
    for line in payload.splitlines()[:64]:
        if not line or b":" not in line or len(line) > 512:
            continue
        raw_name = line.split(b":", 1)[0].strip()
        try:
            name = raw_name.decode("ascii").lower()
        except UnicodeDecodeError:
            continue
        if (
            re.fullmatch(r"[a-z0-9][a-z0-9-]{0,78}", name)
            and not _sensitive(name)
            and name not in names
        ):
            names.append(name)
    return names


def _read_protobuf_varint(payload: bytes, offset: int):
    value = 0
    shift = 0
    for _ in range(10):
        if offset >= len(payload):
            return None, offset
        byte = payload[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    return None, offset


def build_protobuf_descriptor_registry(descriptor_set_base64: str):
    """Load an operator-trusted FileDescriptorSet into an isolated, bounded pool."""
    result = {
        "status": "not_configured",
        "files_loaded": 0,
        "services_loaded": 0,
        "methods_loaded": 0,
        "methods": [],
        "methods_by_path": {},
        "pool": None,
        "error_code": "",
    }
    if not isinstance(descriptor_set_base64, str) or not descriptor_set_base64.strip():
        return result
    try:
        encoded = descriptor_set_base64.strip()
        if len(encoded) > 512_000:
            result.update(status="rejected", error_code="descriptor_set_encoded_size_limit")
            return result
        raw = base64.b64decode(encoded, validate=True)
        if not raw or len(raw) > 256_000:
            result.update(status="rejected", error_code="descriptor_set_size_limit")
            return result

        from google.protobuf import descriptor_pool, message_factory
        from google.protobuf.descriptor_pb2 import FileDescriptorSet

        descriptor_set = FileDescriptorSet()
        descriptor_set.ParseFromString(raw)
        files = list(descriptor_set.file)
        if not files or len(files) > 64:
            result.update(status="rejected", error_code="descriptor_file_count_limit")
            return result
        file_by_name = {}
        total_services = 0
        total_methods = 0
        total_message_types = 0
        total_fields = 0

        def count_messages(messages, depth=0):
            nonlocal total_message_types, total_fields
            if depth > 8:
                raise ValueError("descriptor_message_depth_limit")
            for message in messages:
                total_message_types += 1
                total_fields += len(message.field)
                if total_message_types > 1024 or total_fields > 8192 or len(message.field) > 256:
                    raise ValueError("descriptor_type_or_field_limit")
                count_messages(message.nested_type, depth + 1)

        for file_proto in files:
            name = str(file_proto.name or "")
            if not name or len(name) > 240 or name in file_by_name:
                result.update(status="rejected", error_code="invalid_or_duplicate_descriptor_file")
                return result
            if len(file_proto.service) > 128:
                result.update(status="rejected", error_code="descriptor_service_limit")
                return result
            total_services += len(file_proto.service)
            for service in file_proto.service:
                if len(service.method) > 256:
                    result.update(status="rejected", error_code="descriptor_method_limit")
                    return result
                total_methods += len(service.method)
            count_messages(file_proto.message_type)
            file_by_name[name] = file_proto
        if total_services > 128 or total_methods > 512:
            result.update(status="rejected", error_code="descriptor_service_or_method_limit")
            return result

        pool = descriptor_pool.DescriptorPool()
        default_pool = descriptor_pool.Default()
        loaded_default = set()

        def add_default_dependency(name, depth=0):
            if name in loaded_default or depth > 8:
                return
            try:
                descriptor = default_pool.FindFileByName(name)
            except KeyError:
                raise ValueError("missing_descriptor_dependency")
            for dependency in descriptor.dependencies:
                add_default_dependency(dependency.name, depth + 1)
            try:
                pool.AddSerializedFile(descriptor.serialized_pb)
            except Exception:
                # A previous transitive dependency may already have registered it.
                pool.FindFileByName(name)
            loaded_default.add(name)

        pending = dict(file_by_name)
        progress = True
        while pending and progress:
            progress = False
            for name, file_proto in list(pending.items()):
                ready = True
                for dependency in file_proto.dependency:
                    if dependency in pending:
                        ready = False
                        break
                    try:
                        pool.FindFileByName(dependency)
                    except KeyError:
                        add_default_dependency(dependency)
                if not ready:
                    continue
                pool.Add(file_proto)
                del pending[name]
                progress = True
        if pending:
            result.update(status="rejected", error_code="unresolved_descriptor_dependencies")
            return result

        methods_by_path = {}
        methods = []
        for file_name in sorted(file_by_name):
            file_descriptor = pool.FindFileByName(file_name)
            for service in file_descriptor.services_by_name.values():
                for method in service.methods:
                    method_path = f"/{service.full_name}/{method.name}"
                    record = {
                        "method_path": method_path,
                        "service": service.full_name,
                        "method": method.name,
                        "input_type": method.input_type.full_name,
                        "output_type": method.output_type.full_name,
                        "client_streaming": bool(method.client_streaming),
                        "server_streaming": bool(method.server_streaming),
                    }
                    methods_by_path[method_path] = record
                    methods.append(record)
        result.update({
            "status": "loaded",
            "files_loaded": len(file_by_name),
            "services_loaded": total_services,
            "methods_loaded": len(methods),
            "methods": methods[:512],
            "methods_by_path": methods_by_path,
            "pool": pool,
            "message_factory": message_factory,
            "descriptor_source_sha256": hashlib.sha256(raw).hexdigest(),
            "field_values_persisted": False,
        })
        return result
    except Exception as exc:
        result.update(
            status="rejected",
            error_code=(
                str(exc)[:96]
                if str(exc) in {
                    "descriptor_message_depth_limit",
                    "descriptor_type_or_field_limit",
                    "missing_descriptor_dependency",
                }
                else "descriptor_set_parse_or_pool_error"
            ),
        )
        return result


_PROTO_FIELD_TYPE_NAMES = {
    1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32",
    6: "fixed64", 7: "fixed32", 8: "bool", 9: "string", 10: "group",
    11: "message", 12: "bytes", 13: "uint32", 14: "enum",
    15: "sfixed32", 16: "sfixed64", 17: "sint32", 18: "sint64",
}


def _descriptor_field_inventory(message, prefix="", depth=0, output=None):
    """Return field names/types/presence only; never serialize message values."""
    output = output if output is not None else []
    sensitive_count = 0
    if depth >= 6 or len(output) >= 256:
        return output, sensitive_count
    try:
        present_fields = message.ListFields()
    except Exception:
        return output, sensitive_count
    for field, value in present_fields[:256]:
        if len(output) >= 256:
            break
        if _sensitive(field.name):
            sensitive_count += 1
            continue
        safe_name = _safe_name(field.name, 80)
        if not safe_name:
            continue
        field_path = f"{prefix}.{safe_name}" if prefix else safe_name
        field_type = _PROTO_FIELD_TYPE_NAMES.get(int(field.type), "unknown")
        repeated = getattr(field, "is_repeated", None)
        if repeated is None:
            repeated = getattr(field, "label", None) == getattr(field, "LABEL_REPEATED", 3)
        repeated = bool(repeated)
        item = {
            "field_name": safe_name,
            "field_path": field_path[:240],
            "field_number": int(field.number),
            "field_type": field_type,
            "present": True,
            "repeated": repeated,
        }
        if field.message_type is not None:
            item["message_type"] = str(field.message_type.full_name)[:180]
        output.append(item)
        if field.message_type is not None and depth < 5:
            children = list(value)[:8] if repeated else [value]
            for child in children:
                if hasattr(child, "ListFields"):
                    _, nested_sensitive = _descriptor_field_inventory(
                        child, field_path, depth + 1, output
                    )
                    sensitive_count += nested_sensitive
                    if len(output) >= 256:
                        break
    return output, sensitive_count


def _decode_protobuf_with_descriptor(payload: bytes, descriptor_registry, method_path, direction="response"):
    """Decode one message using an explicitly loaded service/method descriptor."""
    base = {
        "descriptor_decode_status": "descriptor_unavailable",
        "protobuf_schema_resolved": False,
        "field_values_persisted": False,
    }
    if not isinstance(payload, bytes) or len(payload) > MAX_MESSAGE_BYTES:
        base["descriptor_decode_status"] = "invalid_or_oversized"
        return base
    if not isinstance(descriptor_registry, dict) or descriptor_registry.get("status") != "loaded":
        return base
    methods = descriptor_registry.get("methods_by_path", {})
    method = methods.get(str(method_path or "")) if isinstance(methods, dict) else None
    if not isinstance(method, dict):
        base["descriptor_decode_status"] = "method_descriptor_not_found"
        return base
    type_key = "input_type" if str(direction).lower() == "request" else "output_type"
    message_type_name = str(method.get(type_key) or "")
    pool = descriptor_registry.get("pool")
    factory = descriptor_registry.get("message_factory")
    if not pool or not callable(getattr(factory, "GetMessageClass", None)) or not message_type_name:
        base["descriptor_decode_status"] = "message_descriptor_unavailable"
        return base
    stage = "message_descriptor_lookup"
    try:
        descriptor = pool.FindMessageTypeByName(message_type_name)
        stage = "dynamic_message_class"
        message_class = factory.GetMessageClass(descriptor)
        instance = message_class()
        stage = "protobuf_message_parse"
        # ParseFromString raises DecodeError for truncated or malformed messages.
        # Its return value differs across supported protobuf runtime versions.
        instance.ParseFromString(payload)
        stage = "descriptor_field_inventory"
        fields, sensitive_count = _descriptor_field_inventory(instance)
        return {
            "descriptor_decode_status": "decoded",
            "protobuf_schema_resolved": True,
            "grpc_method_path": str(method_path)[:240],
            "protobuf_message_type": message_type_name[:180],
            "protobuf_direction": "request" if str(direction).lower() == "request" else "response",
            "protobuf_field_count": len(fields),
            "protobuf_fields": fields[:256],
            "sensitive_field_names_omitted": min(256, sensitive_count),
            "field_values_persisted": False,
        }
    except Exception as exc:
        base["descriptor_decode_status"] = "message_parse_failed"
        base["descriptor_decode_stage"] = stage
        base["descriptor_decode_error_type"] = type(exc).__name__[:80]
        return base


def _decode_protobuf_wire(payload: bytes):
    """Decode bounded Protobuf wire structure while discarding all field values."""
    if not isinstance(payload, bytes) or len(payload) > MAX_MESSAGE_BYTES:
        return {"decode_status": "invalid_or_oversized", "protobuf_wire_decoded": False}
    offset = 0
    fields = {}
    field_count = 0
    while offset < len(payload):
        tag, offset = _read_protobuf_varint(payload, offset)
        if tag is None:
            return {"decode_status": "truncated_tag", "protobuf_wire_decoded": False}
        field_number = tag >> 3
        wire_type = tag & 0x07
        if field_number <= 0 or wire_type in {3, 4, 6, 7}:
            return {"decode_status": "unsupported_or_invalid_wire_tag", "protobuf_wire_decoded": False}
        field_count += 1
        if field_count > 256:
            return {"decode_status": "field_limit_reached", "protobuf_wire_decoded": False}
        value_bytes = 0
        if wire_type == 0:
            decoded, next_offset = _read_protobuf_varint(payload, offset)
            if decoded is None:
                return {"decode_status": "truncated_varint", "protobuf_wire_decoded": False}
            value_bytes = next_offset - offset
            offset = next_offset
        elif wire_type == 1:
            value_bytes = 8
            if offset + value_bytes > len(payload):
                return {"decode_status": "truncated_fixed64", "protobuf_wire_decoded": False}
            offset += value_bytes
        elif wire_type == 2:
            declared, next_offset = _read_protobuf_varint(payload, offset)
            if declared is None or declared > MAX_MESSAGE_BYTES:
                return {"decode_status": "invalid_length_delimited_field", "protobuf_wire_decoded": False}
            offset = next_offset
            value_bytes = int(declared)
            if offset + value_bytes > len(payload):
                return {"decode_status": "truncated_length_delimited_field", "protobuf_wire_decoded": False}
            offset += value_bytes
        elif wire_type == 5:
            value_bytes = 4
            if offset + value_bytes > len(payload):
                return {"decode_status": "truncated_fixed32", "protobuf_wire_decoded": False}
            offset += value_bytes
        item = fields.setdefault(field_number, {
            "field_number": field_number,
            "occurrences": 0,
            "wire_types": [],
            "encoded_value_bytes": 0,
        })
        item["occurrences"] += 1
        item["encoded_value_bytes"] += value_bytes
        if wire_type not in item["wire_types"]:
            item["wire_types"].append(wire_type)
    return {
        "decode_status": "decoded",
        "protobuf_wire_decoded": True,
        "protobuf_schema_resolved": False,
        "field_count": field_count,
        "fields": [fields[number] for number in sorted(fields)[:128]],
        "field_values_persisted": False,
    }


def _inspect_grpc_frames(
    payload, web=False, text_encoded=False, descriptor_registry=None,
    method_path=None, direction="response",
):
    raw = _bounded_bytes(payload)
    if raw is None or not raw:
        return None
    wire_bytes = len(raw)
    if text_encoded:
        compact = b"".join(raw.split())
        try:
            raw = base64.b64decode(compact, validate=True)
        except (ValueError, binascii.Error):
            return None
        if not raw or len(raw) > MAX_MESSAGE_BYTES:
            return None

    offset = 0
    frame_count = 0
    data_frames = 0
    compressed_frames = 0
    trailer_frames = 0
    data_payload_bytes = 0
    max_data_frame_bytes = 0
    trailer_names = []
    protobuf_messages = []
    truncated = False

    while offset < len(raw):
        if frame_count >= MAX_GRPC_FRAMES:
            truncated = True
            break
        if len(raw) - offset < 5:
            return None
        flags = raw[offset]
        frame_length = int.from_bytes(raw[offset + 1:offset + 5], "big")
        offset += 5
        if frame_length > MAX_MESSAGE_BYTES or frame_length > len(raw) - offset:
            return None

        is_trailer = web and flags == 0x80
        if web:
            if flags not in (0x00, 0x01, 0x80):
                return None
        elif flags not in (0x00, 0x01):
            return None

        frame_payload = raw[offset:offset + frame_length]
        offset += frame_length
        frame_count += 1

        if is_trailer:
            trailer_frames += 1
            for name in _grpc_trailer_names(frame_payload):
                if name not in trailer_names and len(trailer_names) < 64:
                    trailer_names.append(name)
        else:
            data_frames += 1
            if flags == 0x01:
                compressed_frames += 1
                message_metadata = {
                    "decode_status": "compressed_frame_not_decoded",
                    "protobuf_wire_decoded": False,
                    "field_values_persisted": False,
                }
            else:
                message_metadata = _decode_protobuf_wire(frame_payload)
                if descriptor_registry is not None and method_path:
                    # The descriptor-aware parser validates the full typed message
                    # independently; a conservative generic wire parser must not
                    # prevent schema resolution for a valid descriptor-backed frame.
                    descriptor_metadata = _decode_protobuf_with_descriptor(
                        frame_payload, descriptor_registry, method_path, direction
                    )
                    message_metadata.update(descriptor_metadata)
                    if descriptor_metadata.get("protobuf_schema_resolved") is True:
                        message_metadata["protobuf_wire_decoded"] = True
            protobuf_messages.append({
                "frame_index": frame_count - 1,
                **message_metadata,
            })
            data_payload_bytes += frame_length
            max_data_frame_bytes = max(max_data_frame_bytes, frame_length)

    if frame_count == 0:
        return None
    if offset < len(raw):
        truncated = True

    return {
        "frame_count": frame_count,
        "data_frame_count": data_frames,
        "compressed_frame_count": compressed_frames,
        "trailer_frame_count": trailer_frames,
        "data_payload_bytes": data_payload_bytes,
        "max_data_frame_bytes": max_data_frame_bytes,
        "trailer_field_names": trailer_names,
        "truncated_frames": truncated,
        "wire_bytes": wire_bytes,
        "protobuf_payloads_decoded": any(
            item.get("protobuf_wire_decoded") is True for item in protobuf_messages
        ),
        "protobuf_wire_decoded": any(
            item.get("protobuf_wire_decoded") is True for item in protobuf_messages
        ),
        "protobuf_schema_resolved": any(
            item.get("protobuf_schema_resolved") is True for item in protobuf_messages
        ),
        "protobuf_messages": protobuf_messages[:MAX_GRPC_FRAMES],
        "frame_payloads_persisted": False,
        "field_values_persisted": False,
        "trailer_values_persisted": False,
    }


class GRPCAdapter(ProtocolAdapter):
    """gRPC frame inventory with bounded Protobuf wire-metadata decoding."""

    protocol = "grpc"

    def inspect(self, payload, descriptor_registry=None, method_path=None, direction="response"):
        parsed = _inspect_grpc_frames(
            payload, web=False, descriptor_registry=descriptor_registry,
            method_path=method_path, direction=direction,
        )
        if parsed is None:
            return None
        parsed.update({
            "protocol": self.protocol,
            "transport": "grpc_http2",
        })
        return parsed

    def describe(self):
        description = super().describe()
        description["protobuf_payloads_decoded"] = True
        description["protobuf_decode_level"] = "wire_metadata_or_operator_trusted_descriptor_set"
        description["protobuf_schema_resolved"] = "when_matching_descriptor_set_is_supplied"
        description["field_values_persisted"] = False
        description["frame_payloads_persisted"] = False
        return description

    def build_test_plan(self, inventory=None):
        plan = super().build_test_plan(inventory)
        plan["candidate_checks"] = [
            "grpc_frame_compression_flag_review",
            "grpc_message_size_boundary_review",
            "grpc_stream_message_count_review",
            "grpc_http_status_and_content_type_review",
        ]
        plan["reason"] = (
            "Bounded Protobuf wire structure is decoded without field values. Descriptors/reflection "
            "and RPC method invocation remain disabled."
        )
        return plan


class GRPCWebAdapter(ProtocolAdapter):
    """gRPC-Web binary/text frame inventory with trailer field-name-only parsing."""

    protocol = "grpc-web"

    def inspect(
        self, payload, text_encoded=False, descriptor_registry=None,
        method_path=None, direction="response",
    ):
        parsed = _inspect_grpc_frames(
            payload, web=True, text_encoded=text_encoded,
            descriptor_registry=descriptor_registry, method_path=method_path,
            direction=direction,
        )
        if parsed is None:
            return None
        parsed.update({
            "protocol": self.protocol,
            "transport": "grpc_web_text" if text_encoded else "grpc_web_binary",
        })
        return parsed

    def describe(self):
        description = super().describe()
        description["protobuf_payloads_decoded"] = True
        description["protobuf_decode_level"] = "wire_metadata_or_operator_trusted_descriptor_set"
        description["protobuf_schema_resolved"] = "when_matching_descriptor_set_is_supplied"
        description["field_values_persisted"] = False
        description["frame_payloads_persisted"] = False
        description["trailer_values_persisted"] = False
        return description

    def build_test_plan(self, inventory=None):
        plan = super().build_test_plan(inventory)
        plan["candidate_checks"] = [
            "grpc_web_frame_type_review",
            "grpc_web_trailer_metadata_review",
            "grpc_web_base64_transport_review",
            "grpc_web_message_size_boundary_review",
        ]
        plan["reason"] = (
            "Framing and trailer names are passively inventoried. Matching message fields may be "
            "resolved only with an operator-trusted FileDescriptorSet and explicit synthetic-data "
            "consent. Trailer values and active RPC method invocation remain disabled."
        )
        return plan


_ADAPTERS = {
    "json-rpc": JSONRPCAdapter(),
    "xml-rpc": XMLRPCAdapter(),
    "grpc": GRPCAdapter(),
    "grpc-web": GRPCWebAdapter(),
}


def get_protocol_adapter(protocol):
    normalized = str(protocol or "").strip().lower().replace("_", "-")
    normalized = {"grpcweb": "grpc-web", "grpc-web-text": "grpc-web"}.get(normalized, normalized)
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
