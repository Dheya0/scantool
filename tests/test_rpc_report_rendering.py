"""Render smoke tests for sanitized RPC observations in scan reports."""

from pathlib import Path

from jinja2 import Environment

from scanner.i18n import TRANSLATIONS


ROOT = Path(__file__).resolve().parents[1]
REPORT_TEMPLATE = ROOT / "scanner" / "templates" / "report_template.html"


def test_full_report_template_parses_with_jinja():
    source = REPORT_TEMPLATE.read_text(encoding="utf-8")
    Environment().parse(source)


def test_rpc_report_section_renders_only_safe_metadata():
    source = REPORT_TEMPLATE.read_text(encoding="utf-8")
    start = source.index("{% set protocol_message_inventory")
    end = source.index('<div class="page-break"></div>', start)
    section = source[start:end]

    inventory = {
        "observation_count": 3,
        "observations": [
            {
                "protocol": "json-rpc",
                "endpoint_path": "/rpc/{id}",
                "direction": "request",
                "http_method": "POST",
                "http_status": 200,
                "messages": [
                    {
                        "message_kind": "request",
                        "method": "orders.lookup",
                        "parameter_names": ["orderId", "profile.displayName"],
                    }
                ],
            },
            {
                "protocol": "xml-rpc",
                "endpoint_path": "/xmlrpc",
                "direction": "response",
                "http_method": "POST",
                "http_status": 200,
                "message_kind": "success_response",
                "method": "",
                "parameter_types": ["string", "int"],
            },
            {
                "protocol": "grpc-web",
                "endpoint_path": "/grpc-web/Inventory/Get",
                "direction": "response",
                "http_method": "POST",
                "http_status": 200,
                "transport": "grpc_web_binary",
                "frame_count": 2,
                "data_frame_count": 1,
                "compressed_frame_count": 0,
                "trailer_frame_count": 1,
                "trailer_field_names": ["grpc-status", "content-type"],
            },
        ],
        "raw_messages_persisted": False,
        "message_values_persisted": False,
        "active_protocol_requests_sent": 0,
    }
    rendered = Environment(autoescape=True).from_string(section).render(
        results={"context": {"protocol_message_inventory": inventory}},
        lang="en",
    )

    assert "Observed RPC Message Inventory" in rendered
    assert "orders.lookup" in rendered
    assert "profile.displayName" in rendered
    assert "xml-rpc" in rendered
    assert "string, int" in rendered
    assert "grpc-web" in rendered
    assert "2 frame(s)" in rendered
    assert "grpc-status, content-type" in rendered
    assert "POST 200" in rendered
    assert "No additional RPC calls were sent." in rendered
    for secret in ("private-value", "request-id-value", "raw-message-value"):
        assert secret not in rendered


def test_site_map_and_site_library_templates_parse_with_jinja():
    for filename in ("site_map.html", "site_profiles.html"):
        source = (ROOT / "scanner" / "templates" / filename).read_text(encoding="utf-8")
        Environment().parse(source)


def test_site_map_javascript_uses_safe_dom_text_and_no_raw_html_injection():
    source = (ROOT / "scanner" / "static" / "js" / "site_map.js").read_text(encoding="utf-8")

    assert "textContent" in source
    assert "createElementNS" in source
    assert ".innerHTML" not in source
    assert "pointerdown" in source
    assert "pointermove" in source


def test_registered_engine_catalogue_renders_passive_observers_from_raw_and_exported_coverage():
    from scanner.main_routes import _safe_export_coverage

    html_source = (ROOT / "scanner" / "templates" / "results.html").read_text(encoding="utf-8")
    pdf_source = REPORT_TEMPLATE.read_text(encoding="utf-8")
    html_start = html_source.index("{% set registry_raw = coverage.get('module_registry', {}) %}")
    html_end = html_source.index("{% if coverage.get('coverage_gaps') %}", html_start)
    pdf_start = pdf_source.index("{% set registry_raw = coverage.get('module_registry', {}) %}")
    pdf_end = pdf_source.index("{% if coverage.get('module_states') %}", pdf_start)

    coverage = {
        "module_registry": {
            "registered_count": 4,
            "healthy": True,
            "registered_modules": ["FingerprintModule", "PassiveObserverModule", "CrawlerModule", "AvailableEngineModule"],
            "import_failures": [],
        },
        "scheduled_modules": ["CrawlerModule"],
        "selected_modules": ["CrawlerModule"],
        "passive_observers": [
            {"name": "FingerprintModule", "source": "automatic"},
            {"name": "PassiveObserverModule", "source": "operator_selected"},
        ],
    }
    exported_coverage = _safe_export_coverage(coverage)
    env = Environment(autoescape=True)
    html_section = env.from_string(html_source[html_start:html_end])
    pdf_section = env.from_string(pdf_source[pdf_start:pdf_end])

    for candidate in (coverage, exported_coverage):
        translate_ar = lambda key, **params: TRANSLATIONS.get(key, {}).get("ar", key)
        html_rendered = html_section.render(coverage=candidate, lang="ar", t=translate_ar)
        pdf_rendered = pdf_section.render(coverage=candidate, lang="ar")
        assert html_rendered.count("مراقب سلبي") == 2
        assert pdf_rendered.count("مراقب سلبي") == 2
        assert "مجدول للتنفيذ" in html_rendered
        assert "مجدول للتنفيذ" in pdf_rendered
        assert "متاح · غير محدد" in html_rendered
        assert "متاح · غير محدد" in pdf_rendered
