"""Unified inventory of HTTP application contracts and protocol surfaces.

This module performs bounded, same-scope GET discovery only. It parses AsyncAPI,
WSDL and WADL metadata without following remote references or opening messaging
protocol connections. Findings are not created merely because a contract exists.
"""
import json
import logging
import re
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlparse, urlunparse

try:
    import yaml
except ImportError:
    yaml = None

from ..base_module import ScannerModule, got_response
from ..protocol_adapters import describe_protocol_adapter


class UniversalApplicationSurfaceModule(ScannerModule):
    PHASE = 3

    MAX_CANDIDATES = 18
    MAX_DOCUMENT_BYTES = 350_000
    MAX_XML_NODES = 8_000
    MAX_OPERATIONS = 250
    MAX_CHANNELS = 200
    MAX_FORMS = 250
    MAX_WADL_INPUTS_PER_OPERATION = 100
    MAX_WADL_REPRESENTATIONS_PER_OPERATION = 8

    CANDIDATE_PATHS = (
        "/asyncapi.json", "/asyncapi.yaml", "/asyncapi.yml",
        "/api/asyncapi.json", "/api/asyncapi.yaml",
        "/application.wadl", "/api/application.wadl",
        "/service.wsdl", "/services.wsdl", "/?wsdl",
        "/service?wsdl", "/soap?wsdl",
    )

    HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
    ASYNC_PROTOCOLS = {
        "ws", "wss", "mqtt", "mqtts", "amqp", "amqps", "kafka",
        "http", "https", "sse", "nats", "redis", "jms",
    }

    ASYNC_DEFAULT_PORTS = {
        "http": 80, "https": 443, "ws": 80, "wss": 443,
        "mqtt": 1883, "mqtts": 8883, "amqp": 5672, "amqps": 5671,
        "kafka": 9092, "nats": 4222, "redis": 6379, "jms": 61616,
    }

    def __init__(self, context):
        super().__init__(context)
        self._docs_seen = set()

    @staticmethod
    def _local_name(tag):
        return str(tag or "").rsplit("}", 1)[-1].split(":")[-1].lower()

    @staticmethod
    def _safe_name(value, limit=160):
        return str(value or "").strip()[:limit]

    @staticmethod
    def _safe_reference_url(value):
        """Drop URL credentials and query values; retain only non-sensitive names."""
        try:
            parsed = urlparse(str(value or ""))
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return ""
            host = parsed.hostname.lower().rstrip(".")
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = host
            if parsed.port:
                netloc = f"{netloc}:{parsed.port}"
            sensitive = (
                "password", "passwd", "secret", "token", "csrf", "xsrf",
                "session", "authorization", "credential", "apikey", "signature",
                "email", "phone", "address", "dob", "ssn", "accesskey",
            )
            safe_query = []
            from urllib.parse import parse_qsl, urlencode
            for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
                normalized = re.sub(r"[^a-z0-9]", "", key.lower())
                if any(part in normalized for part in sensitive):
                    continue
                safe_query.append((key[:80], ""))
            return urlunparse(parsed._replace(
                netloc=netloc,
                query=urlencode(safe_query, doseq=True),
                fragment="",
            ))
        except (TypeError, ValueError):
            return ""

    def _declared_hosts(self):
        hosts = set()
        target_host = (urlparse(self.context.target_url).hostname or "").lower().rstrip(".")
        if target_host:
            hosts.add(target_host)
        for item in str(self.context.options.get("scope_domains", "") or "").split(","):
            item = item.strip()
            if not item:
                continue
            parsed = urlparse(item if "://" in item else "//" + item)
            host = (parsed.hostname or "").lower().rstrip(".")
            if host:
                hosts.add(host)
        return hosts

    def _is_declared_host(self, host):
        normalized = str(host or "").lower().rstrip(".")
        return bool(normalized and normalized in self._declared_hosts())

    def _same_scope_http_url(self, url):
        if not isinstance(url, str) or not url:
            return False
        try:
            parsed = urlparse(url)
            return (
                parsed.scheme in {"http", "https"}
                and bool(parsed.hostname)
                and self.context.is_in_scope(url)
            )
        except (TypeError, ValueError):
            return False

    def _candidate_urls(self):
        candidates = []
        target = self.context.target_url
        for path in self.CANDIDATE_PATHS:
            candidate = urljoin(target, path)
            if self._same_scope_http_url(candidate):
                candidates.append(candidate)

        discovered = self.context.get_shared_data("urls_found", set()) or set()
        for value in discovered:
            if not isinstance(value, str):
                continue
            lower = urlparse(value).path.lower()
            query = urlparse(value).query.lower()
            suffix_match = lower.endswith((".wsdl", ".wadl", ".asyncapi.json", ".asyncapi.yaml", ".asyncapi.yml"))
            query_match = "wsdl" in query or "asyncapi" in query
            if (suffix_match or query_match) and self._same_scope_http_url(value):
                candidates.append(value)

        seen = set()
        result = []
        for candidate in candidates:
            if candidate not in seen:
                seen.add(candidate)
                result.append(candidate)
            if len(result) >= self.MAX_CANDIDATES:
                break
        return result

    def _read_bounded_text(self, response):
        try:
            content_length = int((response.headers or {}).get("Content-Length", "0") or "0")
        except (TypeError, ValueError):
            content_length = 0
        if content_length > self.MAX_DOCUMENT_BYTES:
            self._close(response)
            return None

        try:
            iterator = getattr(response, "iter_content", None)
            if callable(iterator):
                data = bytearray()
                for chunk in iterator(chunk_size=8192):
                    if not chunk:
                        continue
                    if len(data) + len(chunk) > self.MAX_DOCUMENT_BYTES:
                        return None
                    data.extend(chunk)
                encoding = getattr(response, "encoding", None) or "utf-8"
                return bytes(data).decode(encoding, errors="replace")

            text = str(getattr(response, "text", "") or "")
            if len(text.encode("utf-8", errors="replace")) > self.MAX_DOCUMENT_BYTES:
                return None
            return text
        except (OSError, ValueError, UnicodeError, AttributeError):
            return None
        finally:
            self._close(response)

    @staticmethod
    def _close(response):
        close = getattr(response, "close", None)
        if callable(close):
            close()

    def _fetch_document(self, url):
        try:
            response = self.context.make_request(
                "get",
                url,
                headers={"Accept": "application/json, application/yaml, application/xml, text/xml, */*"},
                timeout=7,
                stream=True,
            )
        except Exception as exc:
            self.logger.debug("Application contract fetch failed for %s: %s", url, exc)
            return None, ""
        if not got_response(response) or response.status_code != 200:
            if response is not None:
                self._close(response)
            return None, ""
        body = self._read_bounded_text(response)
        if body is None:
            return None, ""
        content_type = str((response.headers or {}).get("Content-Type", "")).lower()
        return body, content_type

    def _parse_structured_document(self, body):
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                return data
        except (ValueError, TypeError):
            pass
        if yaml is None:
            return None
        try:
            data = yaml.safe_load(body)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _parse_xml_document(self, body):
        # Explicitly reject DTD/entity declarations. Never resolve schemaLocation/import hrefs.
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", body, re.I):
            return None
        try:
            root = ET.fromstring(body)
        except (ET.ParseError, ValueError):
            return None
        count = 0
        for _ in root.iter():
            count += 1
            if count > self.MAX_XML_NODES:
                return None
        return root

    def _parse_asyncapi(self, data, document_url):
        version = str(data.get("asyncapi", "") or "")
        if not version or not isinstance(data.get("channels"), dict):
            return None

        servers = data.get("servers", {})
        server_records = []
        if isinstance(servers, dict):
            for name, server in list(servers.items())[:40]:
                if not isinstance(server, dict):
                    continue
                raw_url = str(server.get("url") or server.get("host") or "")
                protocol = str(server.get("protocol", "") or "").lower()
                try:
                    parsed = urlparse(raw_url if "://" in raw_url else f"{protocol}://{raw_url}")
                    host = (parsed.hostname or "").lower().rstrip(".")
                    port = parsed.port
                except (TypeError, ValueError):
                    parsed = urlparse("")
                    host = ""
                    port = None
                if not protocol and parsed.scheme:
                    protocol = parsed.scheme.lower()
                allowed = self._is_declared_host(host)
                configured_ports = set()
                for configured_port in self.context.options.get("scope_ports", []) or []:
                    try:
                        configured_ports.add(int(configured_port))
                    except (TypeError, ValueError):
                        continue
                target = urlparse(self.context.target_url)
                target_port = target.port or (443 if target.scheme == "https" else 80)
                effective_port = port or self.ASYNC_DEFAULT_PORTS.get(protocol)
                if effective_port is not None:
                    allowed = allowed and effective_port in configured_ports.union({80, 443, target_port})
                if protocol not in self.ASYNC_PROTOCOLS:
                    protocol = protocol[:32]
                server_records.append({
                    "name": self._safe_name(name, 80),
                    "protocol": protocol,
                    "host": host if allowed else "",
                    "port": effective_port if allowed else None,
                    "scope_status": "declared_scope" if allowed else "not_authorized_or_unresolved",
                    "path_segment_count": len([part for part in parsed.path.split("/") if part]) if allowed else 0,
                })

        channels = []
        for channel_name, channel in list(data.get("channels", {}).items())[:self.MAX_CHANNELS]:
            if not isinstance(channel_name, str) or not isinstance(channel, dict):
                continue
            publish = channel.get("publish")
            subscribe = channel.get("subscribe")
            operations = []
            if isinstance(publish, dict):
                operations.append("publish")
            if isinstance(subscribe, dict):
                operations.append("subscribe")
            # AsyncAPI 3 models operations at the root and references channels locally.
            root_operations = data.get("operations", {})
            if not isinstance(root_operations, dict):
                root_operations = {}
            for operation_name, operation in list(root_operations.items())[:self.MAX_OPERATIONS]:
                if not isinstance(operation, dict):
                    continue
                channel_ref = operation.get("channel", {})
                reference = channel_ref.get("$ref", "") if isinstance(channel_ref, dict) else ""
                expected = "#/channels/" + channel_name.replace("~", "~0").replace("/", "~1")
                if reference == expected:
                    action = str(operation.get("action", "")).lower()
                    operations.append(action or "operation")
            messages = []
            for operation_name in ("publish", "subscribe"):
                operation = channel.get(operation_name)
                if not isinstance(operation, dict):
                    continue
                message = operation.get("message", {})
                if isinstance(message, dict):
                    if isinstance(message.get("oneOf"), list):
                        messages.extend(
                            self._safe_name(item.get("name") or item.get("$ref", "").rsplit("/", 1)[-1])
                            for item in message["oneOf"][:20] if isinstance(item, dict)
                        )
                    else:
                        messages.append(self._safe_name(message.get("name") or message.get("$ref", "").rsplit("/", 1)[-1]))
            channels.append({
                "name": self._safe_name(channel_name, 200),
                "operations": sorted(set(operations)),
                "message_names": [name for name in messages if name][:20],
                "server_names": [
                    self._safe_name(item, 80)
                    for item in (
                        channel.get("servers", [])
                        if isinstance(channel.get("servers", []), list) else []
                    )[:20]
                    if isinstance(item, str)
                ],
            })

        protocols = sorted({
            item["protocol"] for item in server_records if item.get("protocol")
        })
        return {
            "kind": "asyncapi",
            "version": version[:20],
            "document_url": self._safe_reference_url(document_url),
            "server_count": len(server_records),
            "servers": server_records,
            "channel_count": len(channels),
            "channels": channels,
            "protocols": protocols,
            "remote_references_fetched": 0,
        }

    def _parse_wsdl(self, root, document_url):
        root_kind = self._local_name(root.tag)
        if root_kind == "description":
            return self._parse_wsdl2(root, document_url)
        if root_kind != "definitions":
            return None
        namespace = str(root.tag).split("}", 1)[0].lstrip("{") if "}" in root.tag else ""
        if "wsdl" not in namespace.lower() and not any(
            self._local_name(child.tag) == "service" for child in list(root)
        ):
            return None

        nsmap = {
            "wsdl": "http://schemas.xmlsoap.org/wsdl/",
            "soap": "http://schemas.xmlsoap.org/wsdl/soap/",
            "soap12": "http://schemas.xmlsoap.org/wsdl/soap12/",
        }
        target_namespace = str(root.attrib.get("targetNamespace", ""))[:240]
        binding_endpoints = {}
        soap_endpoint_count = 0
        for service in root.iter():
            if self._local_name(service.tag) != "service":
                continue
            for port in list(service):
                if self._local_name(port.tag) != "port":
                    continue
                binding = str(port.attrib.get("binding", "")).split(":")[-1]
                for address in list(port):
                    if self._local_name(address.tag) == "address":
                        location = str(address.attrib.get("location", ""))
                        absolute = urljoin(document_url, location)
                        if self._same_scope_http_url(absolute):
                            is_soap = "soap" in str(address.tag).split("}", 1)[0].lower()
                            binding_endpoints.setdefault(binding, []).append((absolute, is_soap))
                            if is_soap:
                                soap_endpoint_count += 1

        messages = {}
        for message in root.iter():
            if self._local_name(message.tag) == "message":
                name = str(message.attrib.get("name", ""))
                parts = []
                for part in list(message):
                    if self._local_name(part.tag) == "part":
                        parts.append({
                            "name": self._safe_name(part.attrib.get("name"), 100),
                            "element": self._safe_name(part.attrib.get("element"), 160),
                            "type": self._safe_name(part.attrib.get("type"), 160),
                        })
                messages[name] = parts

        operations = []
        endpoint_count = len({
            endpoint
            for endpoint_records in binding_endpoints.values()
            for endpoint, _ in endpoint_records
        })
        for binding in root.iter():
            if self._local_name(binding.tag) != "binding":
                continue
            binding_name = str(binding.attrib.get("name", ""))
            endpoints = binding_endpoints.get(binding_name, [])
            for operation in list(binding):
                if self._local_name(operation.tag) != "operation":
                    continue
                operation_name = self._safe_name(operation.attrib.get("name"), 120)
                soap_action = ""
                for child in operation.iter():
                    if self._local_name(child.tag) == "operation":
                        soap_action = self._safe_name(child.attrib.get("soapAction"), 200)
                for endpoint, is_soap in endpoints:
                    operations.append({
                        "name": operation_name,
                        "binding": self._safe_name(binding_name, 120),
                        "endpoint": self._safe_reference_url(endpoint),
                        "protocol": "soap" if is_soap else "wsdl_http",
                        "soap_action_present": bool(soap_action),
                    })
                    if len(operations) >= self.MAX_OPERATIONS:
                        break
                if len(operations) >= self.MAX_OPERATIONS:
                    break
        return {
            "kind": "wsdl",
            "document_url": self._safe_reference_url(document_url),
            "target_namespace": self._safe_reference_url(target_namespace) or target_namespace[:240],
            "message_count": len(messages),
            "messages": messages,
            "operation_count": len(operations),
            "operations": operations,
            "scoped_endpoint_count": endpoint_count,
            "soap_endpoint_count": soap_endpoint_count,
            "wsdl_version": "1.1",
            "remote_imports_fetched": 0,
        }

    def _parse_wsdl2(self, root, document_url):
        namespace = str(root.tag).split("}", 1)[0].lstrip("{") if "}" in root.tag else ""
        if "wsdl" not in namespace.lower():
            return None
        target_namespace = str(root.attrib.get("targetNamespace", ""))[:240]
        interfaces = {}
        for interface in root.iter():
            if self._local_name(interface.tag) != "interface":
                continue
            name = str(interface.attrib.get("name", ""))
            interfaces[name] = [
                self._safe_name(operation.attrib.get("name"), 120)
                for operation in list(interface)
                if self._local_name(operation.tag) == "operation"
                and operation.attrib.get("name")
            ]

        operations = []
        endpoint_count = 0
        for service in root.iter():
            if self._local_name(service.tag) != "service":
                continue
            interface_name = str(service.attrib.get("interface", "")).split(":")[-1]
            operation_names = interfaces.get(interface_name, [])
            for endpoint in list(service):
                if self._local_name(endpoint.tag) != "endpoint":
                    continue
                address = str(endpoint.attrib.get("address", ""))
                absolute = urljoin(document_url, address)
                if not self._same_scope_http_url(absolute):
                    continue
                endpoint_count += 1
                for operation_name in operation_names[:self.MAX_OPERATIONS]:
                    operations.append({
                        "name": operation_name,
                        "binding": self._safe_name(endpoint.attrib.get("binding"), 120),
                        "endpoint": self._safe_reference_url(absolute),
                        "protocol": "wsdl2",
                        "soap_action_present": False,
                    })
                    if len(operations) >= self.MAX_OPERATIONS:
                        break
                if len(operations) >= self.MAX_OPERATIONS:
                    break
        return {
            "kind": "wsdl",
            "wsdl_version": "2.0",
            "document_url": self._safe_reference_url(document_url),
            "target_namespace": self._safe_reference_url(target_namespace) or target_namespace[:240],
            "message_count": 0,
            "messages": {},
            "operation_count": len(operations),
            "operations": operations,
            "scoped_endpoint_count": endpoint_count,
            "soap_endpoint_count": 0,
            "remote_imports_fetched": 0,
        }

    def _parse_wadl(self, root, document_url):
        if self._local_name(root.tag) != "application":
            return None
        resources_root = next(
            (node for node in root.iter() if self._local_name(node.tag) == "resources"),
            None,
        )
        if resources_root is None:
            return None
        base = str(resources_root.attrib.get("base", "") or document_url)
        absolute_base = urljoin(document_url, base)
        if not self._same_scope_http_url(absolute_base):
            return {
                "kind": "wadl",
                "document_url": self._safe_reference_url(document_url),
                "operation_count": 0,
                "operations": [],
                "scope_status": "base_out_of_scope",
                "remote_references_fetched": 0,
            }

        operations = []

        def parse_param(param):
            name = str(param.attrib.get("name", "")).strip()
            style = str(param.attrib.get("style", "query")).lower()
            location = {
                "query": "query", "template": "path", "header": "header",
                "matrix": "path", "plain": "body", "querystring": "query",
            }.get(style)
            if not name or not location:
                return None
            return {
                "name": name[:120],
                "type": "api_parameter",
                "in": location,
                "value": "",
                "required": str(param.attrib.get("required", "false")).lower() == "true",
            }

        def walk(resource, parent_url, depth):
            if depth > 12 or len(operations) >= self.MAX_OPERATIONS:
                return
            path = str(resource.attrib.get("path", "") or "")
            endpoint = urljoin(parent_url.rstrip("/") + "/", path.lstrip("/"))
            if not self._same_scope_http_url(endpoint):
                return

            for method_node in list(resource):
                if self._local_name(method_node.tag) != "method":
                    continue
                method = str(method_node.attrib.get("name", "GET")).upper()
                if method not in self.HTTP_METHODS:
                    continue
                request_node = next(
                    (node for node in list(method_node) if self._local_name(node.tag) == "request"),
                    None,
                )
                common_inputs = []
                body_variants = []
                loose_body_inputs = []

                if request_node is not None:
                    for request_child in list(request_node):
                        if len(common_inputs) >= self.MAX_WADL_INPUTS_PER_OPERATION:
                            break
                        child_kind = self._local_name(request_child.tag)
                        if child_kind == "param":
                            field = parse_param(request_child)
                            if field:
                                if field["in"] == "body":
                                    if len(loose_body_inputs) < self.MAX_WADL_INPUTS_PER_OPERATION:
                                        loose_body_inputs.append(field)
                                elif len(common_inputs) < self.MAX_WADL_INPUTS_PER_OPERATION:
                                    common_inputs.append(field)
                            continue

                        if child_kind != "representation":
                            continue
                        if len(body_variants) >= self.MAX_WADL_REPRESENTATIONS_PER_OPERATION:
                            break
                        media_type = str(
                            request_child.attrib.get("mediaType", "application/x-www-form-urlencoded")
                        ).strip().lower()[:120]
                        if "json" in media_type:
                            body_kind = "json"
                        elif "xml" in media_type:
                            body_kind = "xml"
                        else:
                            body_kind = "form"

                        representation_inputs = []
                        body_template = {}
                        for representation_child in list(request_child):
                            if len(representation_inputs) >= self.MAX_WADL_INPUTS_PER_OPERATION:
                                break
                            if self._local_name(representation_child.tag) != "param":
                                continue
                            field = parse_param(representation_child)
                            if not field:
                                continue
                            if field["in"] != "body":
                                representation_inputs.append(field)
                            elif body_kind == "json":
                                json_field = {
                                    "name": field["name"],
                                    "type": "api_json",
                                    "in": "body",
                                    "json_path": [field["name"]],
                                    "value": "",
                                    "required": field["required"],
                                }
                                representation_inputs.append(json_field)
                                body_template[field["name"]] = ""
                            elif body_kind == "xml":
                                representation_inputs.append({
                                    "name": "xml_body",
                                    "type": "api_xml_body",
                                    "in": "body",
                                    "value": "",
                                    "required": field["required"],
                                })
                            else:
                                field["type"] = "api_parameter"
                                representation_inputs.append(field)

                        body_variants.append({
                            "content_type": body_kind,
                            "body_content_type": media_type,
                            "body_template": body_template,
                            "inputs": representation_inputs,
                            "representation_element": self._safe_name(
                                request_child.attrib.get("element"), 160
                            ),
                        })

                if loose_body_inputs:
                    if not body_variants:
                        body_variants.append({
                            "content_type": "form",
                            "body_content_type": "application/x-www-form-urlencoded",
                            "body_template": {},
                            "inputs": [],
                        })
                    for variant in body_variants:
                        for field in loose_body_inputs[:self.MAX_WADL_INPUTS_PER_OPERATION]:
                            copied = dict(field)
                            if variant["content_type"] == "json":
                                copied["type"] = "api_json"
                                copied["json_path"] = [copied["name"]]
                                variant["body_template"][copied["name"]] = ""
                            elif variant["content_type"] == "xml":
                                copied = {
                                    "name": "xml_body",
                                    "type": "api_xml_body",
                                    "in": "body",
                                    "value": "",
                                    "required": copied.get("required", False),
                                }
                            variant["inputs"].append(copied)

                if not body_variants:
                    body_variants.append({
                        "content_type": "form",
                        "body_content_type": "application/x-www-form-urlencoded",
                        "body_template": {},
                        "inputs": [],
                        "representation_element": "",
                    })

                safe_read_methods = {"GET", "HEAD", "OPTIONS"}
                requested_stateful_methods = {
                    str(item).upper()
                    for item in self.context.options.get("wadl_allowed_stateful_methods", []) or []
                    if isinstance(item, str)
                }
                requested_stateful_methods.intersection_update({"POST", "PUT", "PATCH", "DELETE"})
                test_allowed = method in safe_read_methods or method in requested_stateful_methods
                operations.append({
                    "method": method,
                    "endpoint": self._safe_reference_url(endpoint),
                    "name": self._safe_name(method_node.attrib.get("id"), 120),
                    "inputs": common_inputs,
                    "body_variants": body_variants,
                    "request_media_types": sorted({
                        variant["body_content_type"] for variant in body_variants
                    }),
                    "active_test_allowed": test_allowed,
                    "operator_opt_in_required": method not in safe_read_methods and not test_allowed,
                })

            for child in list(resource):
                if self._local_name(child.tag) == "resource":
                    walk(child, endpoint, depth + 1)

        for resource in list(resources_root):
            if self._local_name(resource.tag) == "resource":
                walk(resource, absolute_base, 0)

        return {
            "kind": "wadl",
            "document_url": self._safe_reference_url(document_url),
            "base_url": self._safe_reference_url(absolute_base),
            "operation_count": len(operations),
            "operations": operations,
            "remote_references_fetched": 0,
        }

    def _record_wadl_forms(self, contract, forms):
        for operation in contract.get("operations", []):
            if not operation.get("active_test_allowed", False):
                continue
            endpoint = operation.get("endpoint", "")
            if not self._same_scope_http_url(endpoint):
                continue
            variants = operation.get("body_variants") or [{
                "content_type": "form",
                "body_content_type": "application/x-www-form-urlencoded",
                "body_template": {},
                "inputs": [],
            }]
            for variant in variants:
                if len(forms) >= self.MAX_FORMS:
                    return
                inputs = list(operation.get("inputs", [])) + list(variant.get("inputs", []))
                forms.append({
                    "url": endpoint,
                    "method": str(operation.get("method", "GET")).lower(),
                    "inputs": inputs,
                    "source": "WADL contract",
                    "content_type": variant.get("content_type", "form"),
                    "body_content_type": variant.get("body_content_type", "application/x-www-form-urlencoded"),
                    "body_template": variant.get("body_template", {}),
                })

    def _routing_plan(self, contracts):
        protocols = set()
        candidate_protocols = set()
        if contracts.get("asyncapi"):
            for contract in contracts["asyncapi"]:
                for protocol in contract.get("protocols", []):
                    normalized = str(protocol).lower()
                    protocols.add({
                        "ws": "websocket", "wss": "websocket",
                        "http": "rest", "https": "rest",
                    }.get(normalized, normalized))
        if contracts.get("wsdl"):
            if any(item.get("soap_endpoint_count", 0) for item in contracts["wsdl"]):
                protocols.add("soap")
            else:
                protocols.add("wsdl")
        if contracts.get("wadl") or contracts.get("openapi"):
            protocols.add("rest")

        technology_inventory = self.context.get_shared_data("technology_inventory", {}) or {}
        tech_map = technology_inventory.get("technologies", {}) if isinstance(technology_inventory, dict) else {}
        protocol_names = {
            "GraphQL": "graphql", "WebSocket": "websocket",
            "Server-Sent Events": "sse", "gRPC": "grpc", "gRPC-Web": "grpc-web",
            "SOAP": "soap", "XML-RPC": "xml-rpc", "JSON-RPC": "json-rpc",
            "CBOR": "cbor", "MessagePack": "msgpack",
            "Protocol Buffers": "protobuf",
        }
        for technology_name in tech_map:
            protocol = protocol_names.get(technology_name)
            if protocol == "graphql":
                candidate_protocols.add(protocol)
            elif protocol:
                protocols.add(protocol)

        # A path containing the word "graphql" is only a naming heuristic,
        # not proof that the service implements GraphQL. Preserve it as a
        # candidate for operator review without routing GraphQL test engines.
        for url in self.context.get_shared_data("apis_found", set()) or set():
            if isinstance(url, str) and "graphql" in url.lower():
                candidate_protocols.add("graphql")
        for form in self.context.get_shared_data("forms_found", []) or []:
            if isinstance(form, dict) and "graphql" in str(form.get("url", "")).lower():
                candidate_protocols.add("graphql")

        for item in self.context.get_shared_data("browser_network_observations", []) or []:
            if not isinstance(item, dict):
                continue
            resource_type = str(item.get("resource_type", "")).lower()
            observed_protocol = str(item.get("protocol", "")).lower()
            request_type = str(item.get("request_content_type", "")).lower()
            response_type = str(item.get("response_mime_type", "")).lower()
            if (
                observed_protocol == "graphql"
                or bool(item.get("graphql_operation_present"))
                or "application/graphql" in request_type
                or "graphql" in response_type
            ):
                protocols.add("graphql")
            elif (
                observed_protocol == "grpc-web"
                or "grpc-web" in request_type
                or "grpc-web" in response_type
            ):
                protocols.add("grpc-web")
            elif (
                observed_protocol == "grpc"
                or "application/grpc" in request_type
                or "application/grpc" in response_type
            ):
                protocols.add("grpc")
            elif resource_type == "websocket" or observed_protocol == "websocket":
                protocols.add("websocket")
            elif resource_type == "eventsource" or observed_protocol == "server_sent_events":
                protocols.add("sse")

        routes = []
        if "rest" in protocols or self.context.get_shared_data("forms_found", []):
            routes.append({
                "surface": "http_api",
                "recommended_modules": [
                    "SQLInjectionModuleV5", "XSSModuleV5", "SSRFModule",
                    "AccessControlModule", "AdaptiveBehaviorModule",
                ],
                "execution_policy": "only_if_selected_in_scan_configuration",
            })
        if "graphql" in protocols:
            routes.append({
                "surface": "graphql",
                "recommended_modules": ["GraphQLSecurityModule"],
                "execution_policy": "active_probe_requires_operator_selection",
            })
        if "soap" in protocols:
            routes.append({
                "surface": "soap_xml",
                "recommended_modules": ["XXEModule"],
                "execution_policy": "active_xml_tests_require_operator_selection",
            })
        if "wsdl" in protocols and "soap" not in protocols:
            routes.append({
                "surface": "wsdl_contract",
                "recommended_modules": [],
                "execution_policy": "inventory_only_requires_protocol_adapter_review",
            })
        grpc_descriptor_summary = self.context.get_shared_data(
            "grpc_descriptor_registry_summary", {}
        ) or {}
        grpc_descriptor_summary = (
            grpc_descriptor_summary if isinstance(grpc_descriptor_summary, dict) else {}
        )
        grpc_descriptor_status = str(
            grpc_descriptor_summary.get("descriptor_status") or "not_configured"
        )[:40]
        grpc_descriptor_methods = max(
            0, int(grpc_descriptor_summary.get("descriptor_methods_loaded", 0) or 0)
        )
        for protocol in sorted(protocols.intersection({"grpc", "grpc-web", "xml-rpc", "json-rpc", "cbor", "msgpack", "protobuf"})):
            adapter = describe_protocol_adapter(protocol)
            route = {
                "surface": protocol,
                "recommended_modules": [],
                "protocol_adapter": adapter,
                "execution_policy": (
                    "metadata_parser_available_active_execution_disabled"
                    if adapter.get("status") == "inventory_parser_available"
                    else "inventory_only_no_dedicated_protocol_adapter"
                ),
            }
            if protocol in {"grpc", "grpc-web"}:
                route.update({
                    "descriptor_registry_status": grpc_descriptor_status,
                    "descriptor_methods_loaded": grpc_descriptor_methods,
                    "execution_policy": (
                        "descriptor_aware_passive_decode_active_rpc_disabled"
                        if grpc_descriptor_status == "loaded"
                        else "grpc_inventory_only_trusted_descriptor_set_required_for_field_resolution"
                    ),
                    "active_rpc_invocation_enabled": False,
                })
            routes.append(route)
        for protocol in sorted(protocols.intersection({"ws", "wss", "websocket"})):
            routes.append({
                "surface": "websocket",
                "recommended_modules": ["BrowserWorkflowAnalysisModule"],
                "execution_policy": "passive_handshake_inventory_only",
                "dedicated_message_protocol_adapter": "not_implemented",
            })
        if "sse" in protocols:
            routes.append({
                "surface": "server_sent_events",
                "recommended_modules": ["BrowserWorkflowAnalysisModule"],
                "execution_policy": "passive_metadata_only",
            })

        async_only = sorted(protocols.intersection({"mqtt", "mqtts", "amqp", "amqps", "kafka", "nats", "jms", "redis"}))
        gaps = []
        if async_only:
            gaps.append({
                "surface": "async_messaging",
                "protocols": async_only,
                "status": "contract_inventory_only",
                "reason": "No dedicated authenticated broker protocol adapter is implemented.",
            })
        if "websocket" in protocols or "ws" in protocols or "wss" in protocols:
            gaps.append({
                "surface": "websocket_messages",
                "status": "handshake_inventory_only",
                "reason": "Message-level protocol semantics are not tested or persisted.",
            })
        if "wsdl" in protocols and "soap" not in protocols:
            gaps.append({
                "surface": "wsdl_contract",
                "status": "contract_inventory_only",
                "reason": "A dedicated WSDL 2.0 binding adapter is not implemented.",
            })
        for protocol in sorted(protocols.intersection({"grpc", "grpc-web", "xml-rpc", "json-rpc", "cbor", "msgpack", "protobuf"})):
            adapter = describe_protocol_adapter(protocol)
            if protocol in {"grpc", "grpc-web"}:
                if grpc_descriptor_status == "loaded":
                    gaps.append({
                        "surface": protocol,
                        "status": "descriptor_aware_passive_decoder_available_active_rpc_disabled",
                        "reason": "Matching method descriptors can resolve captured message fields; active gRPC method invocation remains disabled.",
                    })
                else:
                    gaps.append({
                        "surface": protocol,
                        "status": "wire_metadata_available_descriptor_set_required",
                        "reason": "Frame and wire metadata can be inventoried, but named request/response fields require a trusted FileDescriptorSet.",
                    })
            elif adapter.get("status") == "inventory_parser_available":
                gaps.append({
                    "surface": protocol,
                    "status": "metadata_parser_available_active_testing_not_implemented",
                    "reason": "Message metadata can be parsed safely, but no active protocol test adapter is enabled.",
                })
            else:
                gaps.append({
                    "surface": protocol,
                    "status": "content_type_or_contract_inventory_only",
                    "reason": "A dedicated protocol-aware encoder, decoder, and test adapter is not implemented.",
                })
        return {
            "detected_protocols": sorted(protocols),
            "candidate_protocols": sorted(candidate_protocols - protocols),
            "routes": routes,
            "coverage_gaps": gaps,
            "active_modules_auto_enabled": [],
            "routing_is_advisory": True,
        }

    def run(self):
        contracts = {
            "openapi": list(self.context.get_shared_data("openapi_contract_inventory", []) or []),
            "asyncapi": [], "wsdl": [], "wadl": [],
        }
        forms = []
        examined = 0

        for url in self._candidate_urls():
            if examined >= self.MAX_CANDIDATES or self.context.remaining_scan_seconds <= 0:
                break
            if url in self._docs_seen:
                continue
            self._docs_seen.add(url)
            examined += 1

            body, content_type = self._fetch_document(url)
            if not body:
                continue

            parsed = None
            if "xml" in content_type or body.lstrip().startswith("<"):
                root = self._parse_xml_document(body)
                if root is None:
                    continue
                wsdl = self._parse_wsdl(root, url)
                if wsdl:
                    contracts["wsdl"].append(wsdl)
                    continue
                wadl = self._parse_wadl(root, url)
                if wadl:
                    contracts["wadl"].append(wadl)
                    self._record_wadl_forms(wadl, forms)
                continue

            parsed = self._parse_structured_document(body)
            if not isinstance(parsed, dict):
                continue
            asyncapi = self._parse_asyncapi(parsed, url)
            if asyncapi:
                contracts["asyncapi"].append(asyncapi)

        if forms:
            self.context.merge_discovery_results(forms=forms)

        summary = {
            "openapi_documents": len(contracts["openapi"]),
            "openapi_paths": sum(item.get("path_count", 0) for item in contracts["openapi"]),
            "openapi_operations": sum(item.get("operation_count", 0) for item in contracts["openapi"]),
            "asyncapi_documents": len(contracts["asyncapi"]),
            "wsdl_documents": len(contracts["wsdl"]),
            "wadl_documents": len(contracts["wadl"]),
            "wadl_operations": sum(item["operation_count"] for item in contracts["wadl"]),
            "wsdl_operations": sum(item["operation_count"] for item in contracts["wsdl"]),
            "asyncapi_channels": sum(item["channel_count"] for item in contracts["asyncapi"]),
            "candidate_documents_examined": examined,
            "remote_references_fetched": 0,
            "known_http_forms": len(self.context.get_shared_data("forms_found", []) or []),
            "known_api_urls": len(self.context.get_shared_data("apis_found", set()) or set()),
            "wadl_safe_read_operations": sum(
                1 for contract in contracts["wadl"]
                for operation in contract.get("operations", [])
                if operation.get("method") in {"GET", "HEAD", "OPTIONS"}
            ),
            "wadl_stateful_operations_enabled_by_operator": sum(
                1 for contract in contracts["wadl"]
                for operation in contract.get("operations", [])
                if operation.get("operator_opt_in_required") is False
                and operation.get("method") in {"POST", "PUT", "PATCH", "DELETE"}
            ),
            "wadl_state_changing_operations_held_back": sum(
                1 for contract in contracts["wadl"]
                for operation in contract.get("operations", [])
                if operation.get("operator_opt_in_required")
            ),
        }
        routing = self._routing_plan(contracts)
        inventory = {
            "version": 1,
            "contracts": contracts,
            "summary": summary,
            "routing_plan": routing,
            "safety": {
                "network_methods_used": ["GET"],
                "state_changing_requests_executed": 0,
                "remote_references_fetched": 0,
                "out_of_scope_endpoints_connected": 0,
            },
        }
        self.context.set_shared_data("universal_application_surface", inventory)
        self.context.set_shared_data("surface_routing_plan", routing)
        self.logger.info(
            "Universal application surface inventory: %s",
            summary,
        )
