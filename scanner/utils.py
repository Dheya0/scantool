# /scanner/utils.py

# --- 1. Standard Library Imports ---
import base64
import binascii
import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

# --- 2. Third-Party Imports ---
import ipaddress
import socket
from urllib.parse import unquote, urlparse

from flask import current_app, render_template, url_for
from flask_mail import Message
from itsdangerous import URLSafeTimedSerializer

# [IMPROVEMENT] Handle optional import safely for the translation library
try:
    from google.cloud import translate_v2 as translate

    GOOGLE_TRANSLATE_AVAILABLE = True
except ImportError:
    GOOGLE_TRANSLATE_AVAILABLE = False
    translate = None

# --- 3. Module-level Setup ---
logger = logging.getLogger(__name__)

_SENSITIVE_QUERY_KEYS = (
    r"password|passwd|token|access[-_]?token|refresh[-_]?token|"
    r"api[-_]?key|client[-_]?secret|secret|authorization|"
    r"proxy[-_]?authorization|session(?:id)?|csrf(?:[-_]?token)?|"
    r"cookie|signature|private[-_]?key|credential"
)


def redact_sensitive_text(message: Any, max_length: int = 500) -> str:
    """Redact common authentication material before persisting diagnostics.

    This is intentionally conservative and bounded: diagnostic messages may
    contain URLs, headers, JSON fragments, or exception text produced by
    third-party HTTP/database libraries.
    """
    try:
        limit = max(0, min(int(max_length), 2000))
    except (TypeError, ValueError, OverflowError):
        limit = 500
    value = str(message or "")[:2000]

    value = re.sub(
        r"(?i)\b(authorization|proxy-authorization)(\s*[:=]\s*)(?:bearer|basic)\s+[^\s,;]+",
        r"\1\2[REDACTED]",
        value,
    )
    value = re.sub(
        r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}",
        r"\1 [REDACTED]",
        value,
    )
    value = re.sub(
        r"(?i)\b(cookie|set-cookie)(\s*:\s*)[^\r\n]+",
        r"\1\2[REDACTED]",
        value,
    )
    value = re.sub(
        rf'''(?i)(["']?(?:{_SENSITIVE_QUERY_KEYS})["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^&\s,;]+)''',
        r"\1[REDACTED]",
        value,
    )
    value = re.sub(r"(://)[^/@\s]+:[^/@\s]+@", r"\1[REDACTED]@", value)
    value = re.sub(
        rf"(?i)([?&](?:{_SENSITIVE_QUERY_KEYS})=)[^&#\s]+",
        r"\1[REDACTED]",
        value,
    )
    return value[:limit]

# [COMPLETE] The full, centralized translation dictionary
TRANSLATIONS = {
    'ar': {
        'security_assessment_report': 'تقرير تقييم أمني',
        'executive_summary': 'الملخص التنفيذي',
        'overall_risk_level': 'مستوى المخاطرة العام',
        'total_vulnerabilities': 'إجمالي الثغرات',
        'critical_findings': 'نتائج حرجة',
        'high_findings': 'نتائج عالية',
        'medium_findings': 'نتائج متوسطة',
        'low_findings': 'نتائج منخفضة',
        'info_findings': 'نتائج إعلامية',
        'key_observations': 'الملاحظات الرئيسية',
        'key_observations_text': 'كشف تقييم {} عن {} ثغرة، مما يشير إلى وضع مخاطرة بمستوى {}.',
        'strategic_recommendation': 'التوصية الاستراتيجية',
        'strategic_recommendation_text': 'يجب إعطاء أولوية قصوى لمعالجة كافة الثغرات ذات الخطورة الحرجة والعالية.',
        'technical_findings': 'النتائج الفنية التفصيلية',
        'description_impact': 'الوصف والأثر',
        'remediation_steps': 'خطوات الإصلاح',
        'technical_evidence': 'الأدلة الفنية',
        'reference': 'مرجع',
        'example_cve': 'مثال CVE',
        'lang_switch': 'Switch to English',
        'report_date': 'تاريخ التقرير',
    },
    'en': {
        'security_assessment_report': 'Security Assessment Report',
        'executive_summary': 'Executive Summary',
        'overall_risk_level': 'Overall Risk Level',
        'total_vulnerabilities': 'Total Vulnerabilities',
        'critical_findings': 'Critical Findings',
        'high_findings': 'High Findings',
        'medium_findings': 'Medium Findings',
        'low_findings': 'Low Findings',
        'info_findings': 'Info Findings',
        'key_observations': 'Key Observations',
        'key_observations_text': 'The assessment of {} identified {} vulnerabilities, indicating a {} risk posture.',
        'strategic_recommendation': 'Strategic Recommendation',
        'strategic_recommendation_text': 'Prioritize remediation of all Critical and High severity vulnerabilities.',
        'technical_findings': 'Detailed Technical Findings',
        'description_impact': 'Description & Impact',
        'remediation_steps': 'Remediation Steps',
        'technical_evidence': 'Technical Evidence',
        'reference': 'Reference',
        'example_cve': 'Example CVE',
        'lang_switch': 'التحويل إلى العربية',
        'report_date': 'Report Date',
    }
}

# Lazy-initialized Google Translate client
translate_client = None


def initialize_translator():
    """Initializes the translation client if not already done."""
    global translate_client
    if GOOGLE_TRANSLATE_AVAILABLE and translate_client is None:
        try:
            # Assumes GOOGLE_APPLICATION_CREDENTIALS env var is set
            translate_client = translate.Client()
            logger.info("Google Cloud Translate client initialized successfully.")
        except Exception as e:
            logger.error(f"Failed to initialize Google Cloud Translate client: {e}")
            translate_client = None


# ========================================================================
#                            Jinja2 Custom Filters
# ========================================================================

def format_datetime_filter(iso_string: str, fmt: str = "%Y-%m-%d %H:%M") -> str:
    """A custom Jinja2 filter to format an ISO datetime string beautifully."""
    if not iso_string: return ""
    try:
        if iso_string.endswith('Z'):
            iso_string = iso_string[:-1] + '+00:00'
        dt_object = datetime.fromisoformat(iso_string)
        return dt_object.strftime(fmt)
    except (ValueError, TypeError):
        return iso_string


# ========================================================================
#                            URL & Data Validation
# ========================================================================

def is_valid_url(url: str) -> bool:
    """Validates if a string is a standard web URL (http or https)."""
    if not isinstance(url, str) or len(url) > 2048: return False
    url_pattern = re.compile(
        r'^(https?://)'
        r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}|'
        r'localhost|'
        r'(?:\d{1,3}\.){3}\d{1,3})'
        r'(?::\d{1,5})?'
        r'(?:/?|[/?]\S+)?$', re.IGNORECASE)
    return bool(url_pattern.match(url))


def is_forbidden_target(url: str) -> bool:
    """
    [فحص 2026-12 — نتيجة H2] يمنع استهداف الأهداف الداخلية/السحابية عبر المنصة
    (حماية الماسح نفسه من التحول لأداة SSRF): localhost، الشبكات الخاصة،
    عناوين link-local/metadata السحابية (169.254.169.254)، والنطاقات الداخلية.
    يُتجاهل الحجب كلياً فقط عند SCANNER_ALLOW_INTERNAL_TARGETS=1 (بيئات معملية معزولة).
    """
    host = (urlparse(url).hostname or '').lower()
    if not host:
        return True
    if host == 'localhost' or host.endswith(('.localhost', '.local', '.internal')):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False  # لا يمكن الحل محلياً — سيكتشف الفحص ذلك لاحقاً بشكل طبيعي
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved \
                or ip.is_unspecified or ip.is_multicast:
            return True
    return False


def clean_for_json(data: Any) -> Any:
    """Recursively cleans data structures to ensure they are JSON serializable."""
    if isinstance(data, (str, int, float, bool, type(None))): return data
    if isinstance(data, dict): return {str(k): clean_for_json(v) for k, v in data.items()}
    if isinstance(data, (list, set)): return [clean_for_json(item) for item in data]
    if isinstance(data, datetime): return data.isoformat()
    return f"[Unserializable Type: {type(data).__name__}]"


def validate_scan_options(form_data: Dict) -> Dict[str, Any]:
    """Validates and sanitizes scanner options from a form-like object."""
    options = {}

    target_url = form_data.get('target_url', '').strip()
    if not is_valid_url(target_url): raise ValueError("Invalid target URL provided.")
    options['target_url'] = target_url

    # [فحص 2026-12 — نتيجة H2] بوابة التفويض: إقرار إلزامي قبل أي فحص.
    # (الواجهة: مربع إقرار إلزامي — الـ API: options.authorization = true)
    auth = form_data.get('authorization_confirmed') or form_data.get('authorization')
    if not auth or str(auth).lower() in ('false', '0', 'off', 'no'):
        raise ValueError(
            "Authorization confirmation is required: you must confirm you own this target "
            "or hold a valid written permission. (يجب تأكيد تفويض فحص الهدف قبل البدء)")
    options['authorization'] = True

    # Sensitive-route batch testing is a separate, explicit per-scan opt-in.
    # It never inherits the general target-authorization checkbox.
    batch_opt_in = str(form_data.get("critical_route_batch_authorized") or "").strip().casefold()
    options["critical_route_batch_authorized"] = batch_opt_in in {"1", "true", "yes", "on"}
    if options["critical_route_batch_authorized"]:
        options["critical_route_batch_authorized_at"] = datetime.now(timezone.utc).isoformat()
        options["critical_route_batch_acknowledgement_version"] = "critical-route-batch-v1"

    # [فحص 2026-12 — نتيجة H2] منع الأهداف الداخلية/السحابية افتراضياً
    if os.getenv('SCANNER_ALLOW_INTERNAL_TARGETS') != '1' and is_forbidden_target(target_url):
        raise ValueError(
            "Internal/cloud-metadata targets are blocked by policy. "
            "(فحص الأهداف الداخلية أو عناوين metadata السحابية ممنوع افتراضياً)")

    try:
        options['thread_count'] = min(max(int(form_data.get('thread_count', 20)), 5), 100)
        options['max_depth'] = min(max(int(form_data.get('max_depth', 5)), 1), 50)
        options['timeout'] = min(max(int(form_data.get('timeout', 20)), 5), 60)
        options['port_scan_timeout'] = min(max(float(form_data.get('port_scan_timeout', 1.5)), 0.5), 5.0)
    except (ValueError, TypeError):
        raise ValueError("Numeric settings (threads, depth, timeout) must be valid numbers.")

    # Per-scan resource limits are client-lowerable but never client-expandable.
    try:
        hard_network_ops = min(
            max(int(os.getenv("SCAN_HARD_MAX_NETWORK_OPERATIONS", "5000")), 100),
            10000,
        )
        hard_duration = min(
            max(int(os.getenv("SCAN_HARD_MAX_DURATION_SECONDS", "5400")), 60),
            86100,
        )
        default_network_ops = min(
            max(int(os.getenv("SCAN_DEFAULT_MAX_NETWORK_OPERATIONS", "2000")), 1),
            hard_network_ops,
        )
        default_duration = min(
            max(int(os.getenv("SCAN_DEFAULT_MAX_DURATION_SECONDS", "3600")), 60),
            hard_duration,
        )
        options['max_network_operations'] = min(
            max(int(form_data.get('max_network_operations', default_network_ops)), 1),
            hard_network_ops,
        )
        options['max_duration_seconds'] = min(
            max(int(form_data.get('max_duration_seconds', default_duration)), 60),
            hard_duration,
        )
    except (ValueError, TypeError):
        raise ValueError("Resource budgets must be valid integer values.")

    # Per-job process resource ceilings. The UI/API can lower the budget,
    # but the operator's hard ceiling always wins.
    try:
        hard_cpu_seconds = min(
            max(int(os.getenv("SCAN_HARD_MAX_CPU_SECONDS", "900")), 1),
            24 * 60 * 60,
        )
        hard_memory_mb = min(
            max(int(os.getenv("SCAN_HARD_MAX_MEMORY_MB", "1024")), 64),
            16 * 1024,
        )
        default_cpu_seconds = min(
            max(int(os.getenv("SCAN_DEFAULT_MAX_CPU_SECONDS", "600")), 1),
            hard_cpu_seconds,
        )
        default_memory_mb = min(
            max(int(os.getenv("SCAN_DEFAULT_MAX_MEMORY_MB", "512")), 64),
            hard_memory_mb,
        )
        options['max_cpu_seconds'] = min(
            max(int(form_data.get('max_cpu_seconds', default_cpu_seconds)), 1),
            hard_cpu_seconds,
        )
        options['max_memory_mb'] = min(
            max(int(form_data.get('max_memory_mb', default_memory_mb)), 64),
            hard_memory_mb,
        )
    except (ValueError, TypeError):
        raise ValueError("CPU and memory resource budgets must be valid integer values.")

    options['scope_domains'] = form_data.get('scope_domains', '').strip()

    raw_scope_paths = form_data.get('scope_paths', [])
    if isinstance(raw_scope_paths, str):
        raw_scope_paths = [item.strip() for item in raw_scope_paths.splitlines() if item.strip()]
    if not isinstance(raw_scope_paths, (list, tuple, set)):
        raise ValueError("scope_paths must be a list of exact absolute URL paths.")
    scope_paths = set()
    for raw_path in raw_scope_paths:
        path = str(raw_path or "").strip()
        decoded_path = unquote(path)
        if (
            not path.startswith("/")
            or len(path) > 2048
            or "?" in path
            or "#" in path
            or "\\" in path
            or any(part in {".", ".."} for part in decoded_path.split("/"))
            or "\\" in decoded_path
        ):
            raise ValueError("Every scope_paths entry must be a safe exact absolute URL path.")
        scope_paths.add(path)
    if len(scope_paths) > 10:
        raise ValueError("A maximum of 10 exact paths may be authorized for a targeted assessment.")
    options["scope_paths"] = sorted(scope_paths)

    # Persistent site intelligence is enabled by default. The cache never
    # substitutes for a changed-surface scan and has a bounded revalidation TTL.
    get_site_values = getattr(form_data, "getlist", None)
    if callable(get_site_values):
        site_values = get_site_values("site_intelligence_enabled")
    else:
        raw_value = form_data.get("site_intelligence_enabled", True)
        site_values = raw_value if isinstance(raw_value, (list, tuple)) else [raw_value]
    if not site_values:
        options["site_intelligence_enabled"] = True
    else:
        truthy_site_values = {"1", "true", "yes", "on"}
        options["site_intelligence_enabled"] = any(
            (value is True) or str(value).strip().lower() in truthy_site_values
            for value in site_values
        )
    raw_force_full = form_data.get("site_force_full_scan", False)
    options["site_force_full_scan"] = str(raw_force_full).strip().lower() in {
        "1", "true", "yes", "on"
    }
    try:
        options["site_scan_cache_hours"] = max(
            1, min(int(form_data.get("site_scan_cache_hours", 24)), 168)
        )
    except (TypeError, ValueError):
        raise ValueError("site_scan_cache_hours must be an integer between 1 and 168.")

    # Port scanning is a separate, explicit authorization. Merely selecting the
    # module must never expand the network scope to a default port list.
    raw_scope_ports = form_data.get('scope_ports', '')
    if isinstance(raw_scope_ports, (list, tuple, set)):
        port_tokens = list(raw_scope_ports)
    else:
        port_tokens = str(raw_scope_ports or '').replace(';', ',').split(',')
    scope_ports = set()
    for token in port_tokens:
        token = str(token).strip()
        if not token:
            continue
        try:
            port = int(token)
        except (TypeError, ValueError):
            raise ValueError("scope_ports must contain comma-separated integer port numbers.")
        if not 1 <= port <= 65535:
            raise ValueError("Every scope port must be between 1 and 65535.")
        scope_ports.add(port)
    if len(scope_ports) > 64:
        raise ValueError("A maximum of 64 explicitly authorized scan ports is allowed.")

    raw_port_scan_auth = form_data.get('authorize_port_scan') or form_data.get('port_scan_authorized')
    port_scan_auth = str(raw_port_scan_auth or '').strip().lower() not in ('', '0', 'false', 'off', 'no', 'none')
    if port_scan_auth and not scope_ports:
        raise ValueError("List the authorized ports before enabling port scanning.")
    options['scope_ports'] = sorted(scope_ports)
    options['port_scan_authorized'] = bool(port_scan_auth and scope_ports)

    # [فحص 2026-12] OOB: من النموذج أو من OOB_URL في البيئة — عنوان خادم interactsh
    options['oob_url'] = (form_data.get('oob_url') or os.getenv('OOB_URL') or '').strip()

    # [فحص 2026-12 — نتيجة H7] بيانات تسجيل الدخول الاختيارية لفحص IDOR: كانت تُهمَل
    # تماماً فلا يعمل الفحص أبداً. تُستخدم في الذاكرة أثناء الفحص فقط ولا تُحفظ.
    for key in ('login_url', 'username_field', 'password_field', 'submit_button', 'username_value',
                'password_value', 'username_value_2', 'password_value_2'):
        val = (form_data.get(key) or '').strip()
        if val:
            options[key] = val

    def _explicit_true(value):
        return value is True or str(value or "").strip().casefold() in {"1", "true", "yes", "on"}

    # Protocol RPC execution is opt-in and restricted to exact read-only method names.
    options["protocol_active_test_authorized"] = _explicit_true(
        form_data.get("protocol_active_test_authorized")
    )
    raw_rpc_methods = form_data.get("protocol_read_only_methods", [])
    if isinstance(raw_rpc_methods, str):
        raw_rpc_methods = [
            item.strip() for item in re.split(r"[,;\n]", raw_rpc_methods) if item.strip()
        ]
    if not isinstance(raw_rpc_methods, (list, tuple, set)):
        raise ValueError("protocol_read_only_methods must be a list of exact RPC method names.")
    rpc_methods = []
    for method_name in list(raw_rpc_methods)[:30]:
        method_name = str(method_name or "").strip()
        if (
            not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{1,119}", method_name)
            or re.search(r"(?i)(password|token|secret|credential|email|phone)", method_name)
            or re.search(
                r"(?i)(^|[._:-])(create|update|delete|remove|destroy|transfer|purchase|"
                r"reset|submit|write|set|grant|revoke|execute|run|publish|mutate)([._:-]|$)",
                method_name,
            )
        ):
            raise ValueError("Only explicit, non-sensitive read-only RPC method names may be allowlisted.")
        if method_name not in rpc_methods:
            rpc_methods.append(method_name)
    options["protocol_read_only_methods"] = rpc_methods
    if rpc_methods and not options["protocol_active_test_authorized"]:
        raise ValueError("Explicit authorization is required before enabling active RPC method checks.")

    # BOLA is never inferred from ordinary authorization to scan. It requires
    # two separate identities and an operator-confirmed synthetic owner-only record.
    options["api_bola_test_authorized"] = _explicit_true(
        form_data.get("api_bola_test_authorized")
    )
    options["api_bola_synthetic_records_confirmed"] = _explicit_true(
        form_data.get("api_bola_synthetic_records_confirmed")
    )
    raw_bola_fixtures = form_data.get("api_bola_test_resources", [])
    if isinstance(raw_bola_fixtures, str):
        try:
            raw_bola_fixtures = json.loads(raw_bola_fixtures) if raw_bola_fixtures.strip() else []
        except (json.JSONDecodeError, TypeError, ValueError):
            raise ValueError("api_bola_test_resources must be valid JSON.")
    if raw_bola_fixtures is None:
        raw_bola_fixtures = []
    if not isinstance(raw_bola_fixtures, list):
        raise ValueError("api_bola_test_resources must be a list of synthetic GET-resource fixtures.")
    bola_fixtures = []
    target_parts = urlparse(target_url)
    scope_domain_tokens = {
        item.strip().casefold().lstrip(".")
        for item in re.split(r"[,;\s]+", str(options.get("scope_domains") or ""))
        if item.strip()
    }
    for fixture in raw_bola_fixtures[:20]:
        if not isinstance(fixture, dict):
            raise ValueError("Every BOLA fixture must be an object.")
        fixture_url = str(fixture.get("url") or "").strip()
        fixture_parts = urlparse(fixture_url)
        fixture_host = (fixture_parts.hostname or "").casefold().rstrip(".")
        host_allowed = bool(
            fixture_host
            and (
                fixture_host == (target_parts.hostname or "").casefold().rstrip(".")
                or any(
                    fixture_host == domain or fixture_host.endswith("." + domain)
                    for domain in scope_domain_tokens
                )
            )
        )
        owner_account = str(fixture.get("owner_account") or "").casefold()
        marker = str(fixture.get("owner_marker") or "")
        resource_marker = str(fixture.get("resource_marker") or "").strip()
        operation_id = str(fixture.get("operation_id") or "").strip()
        raw_restricted_properties = fixture.get("restricted_property_names", [])
        if not isinstance(raw_restricted_properties, list):
            raise ValueError("restricted_property_names must be a list of exact JSON property names.")
        restricted_properties = []
        for property_name in raw_restricted_properties[:20]:
            property_name = str(property_name or "").strip()
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,79}", property_name):
                raise ValueError("Every restricted BOPLA property name must be a safe JSON property identifier.")
            if property_name.casefold() not in {item.casefold() for item in restricted_properties}:
                restricted_properties.append(property_name)
        if (
            not is_valid_url(fixture_url)
            or not host_allowed
            or fixture_parts.username is not None
            or fixture_parts.password is not None
            or fixture_parts.query
            or fixture_parts.fragment
            or owner_account not in {"primary", "secondary"}
            or fixture.get("synthetic") is not True
            or not re.fullmatch(r"[A-Za-z0-9_.-]{8,128}", marker)
            or (resource_marker and not re.fullmatch(r"[A-Za-z0-9_.-]{8,128}", resource_marker))
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", operation_id)
        ):
            raise ValueError(
                "BOLA fixtures must be exact in-scope HTTP(S) GET URLs for confirmed synthetic records, "
                "with a primary/secondary owner, an owner marker, and an OpenAPI operationId."
            )
        bola_fixtures.append({
            "url": fixture_url,
            "method": "GET",
            "owner_account": owner_account,
            "owner_marker": marker,
            # Optional for BOLA-only fixtures; required by the engine to verify
            # BOPLA against the same synthetic record across both identities.
            "resource_marker": resource_marker,
            "operation_id": operation_id,
            "restricted_property_names": restricted_properties,
            "synthetic": True,
        })
    if bola_fixtures and not (
        options["api_bola_test_authorized"]
        and options["api_bola_synthetic_records_confirmed"]
    ):
        raise ValueError(
            "BOLA fixture testing requires explicit api_bola_test_authorized and "
            "api_bola_synthetic_records_confirmed acknowledgements."
        )
    options["api_bola_test_resources"] = bola_fixtures

    # Multi-role identity matrix. Credential material stays inside encrypted scan options.
    options["api_authorization_matrix_authorized"] = _explicit_true(
        form_data.get("api_authorization_matrix_authorized")
    )
    options["api_authorization_matrix_synthetic_records_confirmed"] = _explicit_true(
        form_data.get("api_authorization_matrix_synthetic_records_confirmed")
    )
    raw_identities = form_data.get("api_authorization_test_identities", [])
    if isinstance(raw_identities, str):
        try:
            raw_identities = json.loads(raw_identities) if raw_identities.strip() else []
        except (json.JSONDecodeError, TypeError, ValueError):
            raise ValueError("api_authorization_test_identities must be valid JSON.")
    if raw_identities is None:
        raw_identities = []
    if not isinstance(raw_identities, list) or len(raw_identities) > 8:
        raise ValueError("api_authorization_test_identities must be a list of at most eight test identities.")

    def _matrix_cookie_records(raw_cookies):
        if raw_cookies in (None, "", [], {}):
            return []
        if isinstance(raw_cookies, str):
            raw_cookies = [raw_cookies]
        elif isinstance(raw_cookies, dict):
            if "name" in raw_cookies and "value" in raw_cookies:
                raw_cookies = [raw_cookies]
            else:
                raw_cookies = [
                    {"name": key, "value": value}
                    for key, value in raw_cookies.items()
                ]
        if not isinstance(raw_cookies, (list, tuple)) or len(raw_cookies) > 32:
            raise ValueError("Each matrix identity may provide at most 32 cookies.")
        normalized = []
        for item in raw_cookies:
            if isinstance(item, str) and "=" in item:
                name, value = item.split("=", 1)
                cookie = {"name": name.strip(), "value": value.strip()}
            elif isinstance(item, dict):
                cookie = {
                    "name": str(item.get("name") or "").strip(),
                    "value": item.get("value"),
                }
                if item.get("domain"):
                    cookie["domain"] = str(item.get("domain")).strip().casefold().lstrip(".")
                if item.get("path"):
                    cookie["path"] = str(item.get("path")).strip()
            else:
                raise ValueError("Matrix identity cookies must be name/value records.")
            name = cookie["name"]
            value = cookie.get("value")
            if (
                not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_|~-]{1,128}", name)
                or not isinstance(value, str)
                or not value
                or len(value) > 4096
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ):
                raise ValueError("A matrix identity contains an invalid cookie record.")
            domain = cookie.get("domain", "")
            if domain and not (
                domain == (target_parts.hostname or "").casefold().rstrip(".")
                or any(domain == approved or domain.endswith("." + approved) for approved in scope_domain_tokens)
            ):
                raise ValueError("A matrix identity cookie domain is outside the declared scan scope.")
            path = cookie.get("path", "/")
            if not path.startswith("/") or len(path) > 256 or any(ord(char) < 32 for char in path):
                raise ValueError("A matrix identity cookie path is invalid.")
            normalized.append(cookie)
        return normalized

    def _matrix_header_records(raw_headers):
        if raw_headers in (None, {}):
            return {}
        if not isinstance(raw_headers, dict) or len(raw_headers) > 16:
            raise ValueError("Each matrix identity may provide at most 16 authentication headers.")
        forbidden_headers = {
            "host", "content-length", "connection", "keep-alive", "proxy-connection",
            "proxy-authorization", "transfer-encoding", "te", "trailer", "upgrade",
            "cookie", "set-cookie", "accept-encoding", "expect", "forwarded",
            "x-http-method", "x-http-method-override", "x-method-override",
            "x-original-url", "x-rewrite-url", "x-original-host", "x-override-url",
            "x-envoy-original-path", "x-middleware-rewrite", "x-matched-path",
            "x-now-route-matches",
        }
        normalized = {}
        seen_names = set()
        for raw_name, raw_value in raw_headers.items():
            name = str(raw_name or "").strip()
            lower_name = name.casefold()
            if (
                not re.fullmatch(r"[!#$%&'*+.^_|~0-9A-Za-z-]{1,128}", name)
                or lower_name in forbidden_headers
                or lower_name.startswith(("x-forwarded-", "x-real-ip", "proxy-"))
                or lower_name in seen_names
            ):
                raise ValueError("Matrix identity contains a prohibited or duplicate HTTP header name.")
            if (
                not isinstance(raw_value, str)
                or not raw_value
                or len(raw_value) > 4096
                or any(ord(char) < 32 or ord(char) == 127 for char in raw_value)
            ):
                raise ValueError("Matrix authentication header values must be non-empty, bounded, and contain no control characters.")
            seen_names.add(lower_name)
            normalized[name] = raw_value
        return normalized

    identities = []
    identity_ids = set()
    role_names = set()
    identity_fingerprints = set()
    for profile in raw_identities:
        if not isinstance(profile, dict):
            raise ValueError("Every matrix identity must be a JSON object.")
        identity_id = str(profile.get("identity_id") or "").strip()
        role = str(profile.get("role") or "").strip()
        if (
            not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,47}", identity_id)
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,47}", role)
            or identity_id.casefold() in identity_ids
        ):
            raise ValueError("Matrix identity IDs must be unique safe labels and each identity must have a role.")
        cookies = _matrix_cookie_records(profile.get("cookies"))
        headers = _matrix_header_records(profile.get("headers"))
        anonymous = profile.get("anonymous") is True
        if anonymous and (cookies or headers):
            raise ValueError("An anonymous matrix identity must not include cookies or authentication headers.")
        if not anonymous and not cookies and not headers:
            raise ValueError("Each matrix identity must provide cookies, authentication headers, or explicit anonymous=true.")
        fingerprint_material = {
            "anonymous": anonymous,
            "cookies": sorted(
                (
                    item["name"].casefold(),
                    item["value"],
                    item.get("domain", ""),
                    item.get("path", "/"),
                )
                for item in cookies
            ),
            "headers": sorted(
                (name.casefold(), value) for name, value in headers.items()
            ),
        }
        fingerprint = hashlib.sha256(
            json.dumps(fingerprint_material, separators=(",", ":")).encode("utf-8", "replace")
        ).hexdigest()
        if fingerprint in identity_fingerprints:
            raise ValueError("Every matrix identity must use a distinct authentication session.")
        identity_fingerprints.add(fingerprint)
        identity_ids.add(identity_id.casefold())
        role_names.add(role.casefold())
        identities.append({
            "identity_id": identity_id,
            "role": role,
            "cookies": cookies,
            "headers": headers,
            "anonymous": anonymous,
        })

    raw_matrix_fixtures = form_data.get("api_authorization_matrix_fixtures", [])
    if isinstance(raw_matrix_fixtures, str):
        try:
            raw_matrix_fixtures = (
                json.loads(raw_matrix_fixtures) if raw_matrix_fixtures.strip() else []
            )
        except (json.JSONDecodeError, TypeError, ValueError):
            raise ValueError("api_authorization_matrix_fixtures must be valid JSON.")
    if raw_matrix_fixtures is None:
        raw_matrix_fixtures = []
    if not isinstance(raw_matrix_fixtures, list) or len(raw_matrix_fixtures) > 12:
        raise ValueError("api_authorization_matrix_fixtures must be a list of at most 12 synthetic resources.")

    matrix_fixtures = []
    for fixture in raw_matrix_fixtures:
        if not isinstance(fixture, dict):
            raise ValueError("Every authorization matrix fixture must be a JSON object.")
        fixture_url = str(fixture.get("url") or "").strip()
        fixture_parts = urlparse(fixture_url)
        fixture_host = (fixture_parts.hostname or "").casefold().rstrip(".")
        host_allowed = bool(
            fixture_host
            and (
                fixture_host == (target_parts.hostname or "").casefold().rstrip(".")
                or any(
                    fixture_host == domain or fixture_host.endswith("." + domain)
                    for domain in scope_domain_tokens
                )
            )
        )
        operation_id = str(fixture.get("operation_id") or "").strip()
        resource_marker = str(fixture.get("resource_marker") or "").strip()
        raw_expectations = fixture.get("expected_access_by_role")
        if not isinstance(raw_expectations, dict):
            raise ValueError("expected_access_by_role must map every configured role to allow or deny.")
        expectations = {}
        for raw_role, raw_access in raw_expectations.items():
            role_key = str(raw_role or "").strip().casefold()
            access = str(raw_access or "").strip().casefold()
            if role_key not in role_names or access not in {"allow", "deny"}:
                raise ValueError("Matrix expectations must use configured roles and allow/deny values.")
            expectations[role_key] = access
        if (
            not is_valid_url(fixture_url)
            or not host_allowed
            or fixture_parts.username is not None
            or fixture_parts.password is not None
            or fixture_parts.query
            or fixture_parts.fragment
            or fixture.get("synthetic") is not True
            or not re.fullmatch(r"[A-Za-z0-9_.-]{8,128}", resource_marker)
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", operation_id)
            or set(expectations) != role_names
            or not {"allow", "deny"}.issubset(set(expectations.values()))
        ):
            raise ValueError(
                "Authorization fixtures require an exact in-scope synthetic GET URL, a resource marker, "
                "an OpenAPI operationId, and an explicit allow/deny expectation for every role."
            )
        matrix_fixtures.append({
            "url": fixture_url,
            "method": "GET",
            "operation_id": operation_id,
            "resource_marker": resource_marker,
            "expected_access_by_role": expectations,
            "synthetic": True,
        })

    if identities or matrix_fixtures:
        if len(identities) < 2 or len(role_names) < 2 or not matrix_fixtures:
            raise ValueError(
                "A multi-role matrix requires at least two distinct identities, two roles, and one synthetic fixture."
            )
        if not (
            options["api_authorization_matrix_authorized"]
            and options["api_authorization_matrix_synthetic_records_confirmed"]
        ):
            raise ValueError(
                "Explicit authorization and synthetic-resource confirmation are required for the multi-role matrix."
            )
    options["api_authorization_test_identities"] = identities
    options["api_authorization_matrix_fixtures"] = matrix_fixtures

    # A descriptor set is accepted only as an explicitly trusted operator-provided schema.
    raw_descriptor_set = str(form_data.get("grpc_descriptor_set_base64") or "").strip()
    raw_descriptor_set = re.sub(r"\s+", "", raw_descriptor_set)
    descriptor_trusted = _explicit_true(form_data.get("grpc_descriptor_set_trusted"))
    options["grpc_descriptor_set_base64"] = ""
    options["grpc_descriptor_set_trusted"] = descriptor_trusted
    options["grpc_message_decode_authorized"] = _explicit_true(
        form_data.get("grpc_message_decode_authorized")
    )
    options["grpc_synthetic_messages_confirmed"] = _explicit_true(
        form_data.get("grpc_synthetic_messages_confirmed")
    )
    if raw_descriptor_set:
        if not descriptor_trusted:
            raise ValueError("Confirm that the supplied FileDescriptorSet is a trusted operator-provided schema.")
        if len(raw_descriptor_set) > 512_000:
            raise ValueError("The Base64 FileDescriptorSet exceeds the 512 KB input limit.")
        try:
            descriptor_bytes = base64.b64decode(raw_descriptor_set, validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("grpc_descriptor_set_base64 must contain valid Base64 descriptor data.")
        if not descriptor_bytes or len(descriptor_bytes) > 256_000:
            raise ValueError("The decoded FileDescriptorSet must be between one byte and 256 KB.")
        options["grpc_descriptor_set_base64"] = base64.b64encode(descriptor_bytes).decode("ascii")
    elif (
        descriptor_trusted
        or options["grpc_message_decode_authorized"]
        or options["grpc_synthetic_messages_confirmed"]
    ):
        raise ValueError("A trusted FileDescriptorSet is required before enabling descriptor-based gRPC decoding.")
    if options["grpc_message_decode_authorized"] != options["grpc_synthetic_messages_confirmed"]:
        raise ValueError("gRPC message decoding requires both explicit authorization and synthetic-message confirmation.")
    if options["grpc_message_decode_authorized"] and not descriptor_trusted:
        raise ValueError("gRPC message decoding requires a trusted FileDescriptorSet.")

    raw_modules = form_data.get('modules')
    if isinstance(raw_modules, list):  # صيغة الـ JSON (API)
        options['modules'] = [str(m) for m in raw_modules]
    elif hasattr(form_data, 'getlist'):
        options['modules'] = form_data.getlist('modules[]')
    else:
        options['modules'] = [v for k, v in form_data.items() if k == 'modules[]']
    if not options['modules']:
        # Set default modules if none selected
        options['modules'] = ['FingerprintModule', 'SecurityHeadersModule', 'SQLInjectionModuleV5', 'ModernAttackSurfaceModule']

    options['dynamic_analysis'] = 'on' if form_data.get('dynamic_analysis') else 'off'
    options['ai_enhanced_scan'] = 'on' if form_data.get('ai_enhanced_scan') else 'off'

    return options


# ========================================================================
#                            Email & Token Functions
# ========================================================================

def generate_token(data_to_sign: str, salt: str) -> str:
    """Generic helper to generate a timed, salted token."""
    serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'])
    return serializer.dumps(data_to_sign, salt=salt)


def confirm_token(token: str, salt: str, expiration: int = 3600) -> Optional[str]:
    """Generic helper to confirm a timed, salted token."""
    serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'])
    try:
        return serializer.loads(token, salt=salt, max_age=expiration)
    except Exception:
        return None


def send_confirmation_email(user_email: str):
    """Sends an account confirmation email."""
    from . import mail  # Local import to prevent circular dependency
    token = generate_token(user_email, salt='email-confirm-salt')
    confirm_url = url_for('main.confirm_email_route', token=token, _external=True)
    html = render_template('email/activate.html', confirm_url=confirm_url)
    msg = Message('Confirm Your Account - Ethical Scanner',
                  sender=current_app.config['MAIL_USERNAME'],
                  recipients=[user_email],
                  html=html)
    try:
        mail.send(msg)
    except Exception as e:
        logger.error(f"Failed to send confirmation email to {user_email}: {e}", exc_info=True)


def send_password_reset_email(user_email: str) -> bool:
    """Send a password-reset link only through a configured mailbox channel."""
    from . import mail
    from .models import User

    if hasattr(user_email, "email"):
        user_email = user_email.email
    user_email = str(user_email or "").strip().lower()
    if not user_email:
        return False

    required_mail_settings = ("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD")
    if not all(current_app.config.get(key) for key in required_mail_settings):
        logger.warning("Password reset email is unavailable because SMTP is not configured.")
        return False

    try:
        user = User.query.filter_by(email=user_email).first()
        if not user:
            return False

        token = generate_token(user_email, salt="password-reset-salt")
        reset_url = url_for("main.reset_password_route", token=token, _external=True)
        html = render_template("email/reset_password.html", reset_url=reset_url, user=user)
        sender = current_app.config.get("MAIL_DEFAULT_SENDER") or current_app.config.get("MAIL_USERNAME")
        msg = Message(
            "Password Reset Request - Ethical Scanner",
            sender=sender,
            recipients=[user_email],
            html=html,
        )
        mail.send(msg)
        return True
    except Exception:
        logger.exception("Failed to send password reset email.")
        return False


# ========================================================================
#                           Translation & Reporting
# ========================================================================

def _translate_and_cache(text: str, dest_lang: str) -> str:
    """Handles translation and caching using the configured translation client."""
    from . import redis_client  # Local import
    if not text or dest_lang == 'en': return text
    initialize_translator()
    if not translate_client: return f"[Translation Disabled] {text}"
    cache_key = f"translation_cache:{dest_lang}"
    if redis_client:
        try:
            cached = redis_client.hget(cache_key, text)
            if cached: return cached
        except Exception as e:
            logger.error(f"Redis cache GET error for translation: {e}")

    try:
        result = translate_client.translate(text, source_language='en', target_language=dest_lang)
        translated_text = result['translatedText']
        if redis_client: redis_client.hset(cache_key, text, translated_text)
        return translated_text
    except Exception as e:
        logger.error(f"Translation API call failed for '{text[:40]}...': {e}")
        return f"[Translation Failed] {text}"


def _prepare_report_context(results: dict, lang: str = 'ar', severity_map=None) -> dict:
    """تضمن وجود جميع المفاتيح المطلوبة لمنع أخطاء UndefinedError في القالب."""

    if severity_map is None:
        severity_map = {
            'critical': 'danger',
            'high': 'warning',
            'medium': 'info',
            'low': 'secondary',
            'info': 'secondary'
        }

    if not isinstance(results, dict):
        results = {}

    # --- ضمان وجود الهيكل الأساسي ---
    results.setdefault('risk_score', 0)
    results.setdefault('vulnerabilities', [])
    results.setdefault('target', 'N/A')
    results.setdefault('scan_time', datetime.now().isoformat())

    # [تصحيح الخطأ] ضمان وجود مفتاح context ومفاتيح فرعية داخله
    if 'context' not in results or not isinstance(results['context'], dict):
        results['context'] = {
            'technologies': {},
            'urls_found': [],
            'forms_found': [],
            'interesting_paths': []
        }
    else:
        # ضمان وجود الحقول الفرعية داخل context
        results['context'].setdefault('technologies', {})
        results['context'].setdefault('urls_found', [])
        results['context'].setdefault('forms_found', [])
        results['context'].setdefault('interesting_paths', [])

    # Normalize and validate the finding collection before counting or rendering it.
    raw_findings = results.get('vulnerabilities', [])
    if not isinstance(raw_findings, list):
        raw_findings = []
    findings = [item for item in raw_findings if isinstance(item, dict)]
    results['vulnerabilities'] = findings

    severity_aliases = {
        'critical': 'critical', 'crit': 'critical',
        'high': 'high',
        'medium': 'medium', 'moderate': 'medium',
        'low': 'low',
        'info': 'info', 'informational': 'info', 'none': 'info',
    }
    for vuln in findings:
        if not isinstance(vuln.get('evidence'), dict):
            vuln['evidence'] = {}
        vuln.setdefault('description_translated', None)
        vuln.setdefault('remediation_translated', None)
        vuln.setdefault('threat_intelligence', [])
        raw_severity = str(vuln.get('severity') or 'info').strip().casefold()
        vuln['severity'] = severity_aliases.get(raw_severity, 'info')
        vuln.setdefault('name', 'Unknown Vulnerability')
        vuln.setdefault('description', 'No description available.')
        vuln.setdefault('remediation', 'No remediation steps available.')
        vuln.setdefault('cwe', None)
        vuln.setdefault('detected_at', None)

    # Count only normalized findings. The numeric exposure score is cumulative;
    # using it alone made dozens of Low findings look Critical.
    chart_data = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for vuln in findings:
        chart_data[vuln['severity']] += 1
    chart_total = sum(chart_data.values())
    chart_percentages = {
        severity: (round(count * 100 / chart_total, 1) if chart_total else 0)
        for severity, count in chart_data.items()
    }

    if chart_data['critical'] > 0:
        risk_level = {'color': '#dc3545', 'text_en': 'Critical', 'text_ar': 'حرج جداً'}
    elif chart_data['high'] > 0:
        risk_level = {'color': '#fd7e14', 'text_en': 'High', 'text_ar': 'مرتفع'}
    elif chart_data['medium'] > 0:
        risk_level = {'color': '#ffc107', 'text_en': 'Medium', 'text_ar': 'متوسط'}
    else:
        # Low and Informational findings remain low overall regardless of count.
        risk_level = {'color': '#0dcaf0', 'text_en': 'Low', 'text_ar': 'منخفض'}

   
    translations = {
        'ar': {
            'security_assessment_report': 'تقرير التقييم الأمني',
            'confidentiality_level': 'مستوى السرية: حساس',
            'report_date': 'تاريخ التقرير',
            'scan_id': 'معرف الفحص',
            'executive_summary': 'الملخص التنفيذي',
            'technical_findings': 'النتائج الفنية التفصيلية',
            'overall_risk_level': 'مستوى المخاطرة العام',
            'total_vulnerabilities': 'إجمالي الثغرات',
            'critical_findings': 'ثغرات حرجة',
            'high_findings': 'ثغرات عالية',
            'medium_findings': 'ثغرات متوسطة',
            'low_findings': 'ثغرات منخفضة',
            'description_impact': 'الوصف والأثر المحتمل',
            'remediation_steps': 'خطوات الإصلاح المقترحة',
            'technical_evidence': 'الأدلة التقنية (PoC)',
            'references': 'المراجع والمصادر',
            'no_vulns_found': 'لم يتم العثور على ثغرات أمنية.'
        },
        'en': {
            'security_assessment_report': 'Security Assessment Report',
            'confidentiality_level': 'Classification: Confidential',
            'report_date': 'Report Date',
            'scan_id': 'Scan ID',
            'executive_summary': 'Executive Summary',
            'technical_findings': 'Technical Findings',
            'overall_risk_level': 'Overall Risk Level',
            'total_vulnerabilities': 'Total Vulnerabilities',
            'critical_findings': 'Critical Findings',
            'high_findings': 'High Findings',
            'medium_findings': 'Medium Findings',
            'low_findings': 'Low Findings',
            'description_impact': 'Description & Impact',
            'remediation_steps': 'Remediation Steps',
            'technical_evidence': 'Technical Evidence (PoC)',
            'references': 'References',
            'no_vulns_found': 'No vulnerabilities were found.'
        }
    }

    # اختر اللغة المناسبة
    tr = translations.get(lang, translations['en'])

    return {
        'results': results,
        'lang': lang,
        'chart_data': chart_data,
        'chart_total': chart_total,
        'chart_percentages': chart_percentages,
        'risk_level': risk_level,
        'tr': tr,
        'severity_map': severity_map
    }

