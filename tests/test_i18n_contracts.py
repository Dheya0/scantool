"""Regression tests for AEGIS server/browser translation contracts."""
import re
from pathlib import Path

from flask import Flask, jsonify, request

from scanner.i18n import (
    EN,
    TRANSLATIONS,
    get_lang,
    register_i18n,
    resolve_lang,
    t,
    translate_message,
)


ROOT = Path(__file__).resolve().parents[1]
JS_ROOT = ROOT / "scanner" / "static" / "js"
TEMPLATE_ROOT = ROOT / "scanner" / "templates"


def _literal_translation_refs(paths):
    pattern = re.compile(r"""\b(?:t|tr)\(\s*(['"])([^'"]+)\1""")
    found = set()
    for path in paths:
        source = path.read_text(encoding="utf-8")
        found.update(match.group(2) for match in pattern.finditer(source))
    return found


def _client_dictionary_keys():
    source = (JS_ROOT / "i18n.js").read_text(encoding="utf-8")
    return set(
        re.findall(r"""^\s*['"]([^'"]+)['"]\s*:\s*\{""", source, re.MULTILINE)
    )


def test_server_translation_entries_have_both_languages():
    assert len(TRANSLATIONS) == 753
    assert "sm.type.rpc_endpoints" in TRANSLATIONS
    for key, entry in TRANSLATIONS.items():
        assert isinstance(key, str) and key
        assert set(("ar", "en")).issubset(entry)
        assert isinstance(entry["ar"], str)
        assert isinstance(entry["en"], str)



def test_translation_values_do_not_expose_escaped_unicode_sequences():
    assert "party’s liability" in TRANSLATIONS["sm.ack.limited"]["en"]
    for key, entry in TRANSLATIONS.items():
        for language, value in entry.items():
            assert not re.search(r"\\\\u[0-9a-fA-F]{4}", value), (
                f"{key}.{language} contains a literal Unicode escape"
            )


def test_all_template_translation_calls_exist_on_server():
    refs = _literal_translation_refs(TEMPLATE_ROOT.glob("*.html"))
    # Empty is valid before the full AEGIS template pass is ported; once
    # templates use t(), every literal key must be present in the server table.
    missing = sorted(refs - TRANSLATIONS.keys())
    assert not missing, f"Missing server translations: {missing}"


def test_all_first_party_javascript_translation_calls_exist_in_client_dictionary():
    scripts = [
        path for path in JS_ROOT.glob("*.js")
        if path.name not in {"bootstrap.bundle.min.js", "i18n.js"}
    ]
    refs = _literal_translation_refs(scripts)
    missing = sorted(refs - _client_dictionary_keys())
    assert not missing, f"Missing client translations: {missing}"



def test_wtforms_placeholder_attributes_use_evaluated_translations():
    """Jinja expressions passed inside quoted WTForms kwargs stay literal."""
    offenders = []
    pattern = re.compile(
        r"""\{\{\s*form\.\w+\([\s\S]*?placeholder\s*=\s*(['"])\{\{""",
        flags=re.MULTILINE,
    )
    for template in TEMPLATE_ROOT.rglob("*.html"):
        source = template.read_text(encoding="utf-8")
        if pattern.search(source):
            offenders.append(template.name)
    assert not offenders, (
        "WTForms placeholders must receive evaluated Jinja expressions, "
        "not quoted Jinja source: " + ", ".join(sorted(offenders))
    )


def test_dynamic_translation_scripts_run_after_the_shared_language_dictionary():
    base = (TEMPLATE_ROOT / "base.html").read_text(encoding="utf-8")
    site_map = (TEMPLATE_ROOT / "site_map.html").read_text(encoding="utf-8")
    progress = (TEMPLATE_ROOT / "scan_progress.html").read_text(encoding="utf-8")

    assert "filename='js/i18n.js')" in base
    assert "filename='js/i18n.js')" in base and "defer></script>" in base.split("filename='js/i18n.js')", 1)[1].splitlines()[0]
    assert "filename='js/site_map.js')" in site_map
    assert "filename='js/site_map.js')" in site_map and "defer></script>" in site_map.split("filename='js/site_map.js')", 1)[1].splitlines()[0]
    # The progress monitor binds on DOMContentLoaded, after defer scripts execute.
    assert "document.addEventListener('DOMContentLoaded', bootstrapScanProgress" in (
        (JS_ROOT / "scan_progress.js").read_text(encoding="utf-8")
    )
    assert "filename='js/scan_progress.js')" in progress

def test_language_query_persists_and_switches_template_context():
    app = Flask(__name__)
    app.config.update(TESTING=True, SECRET_KEY="translation-test-secret")
    register_i18n(app)

    @app.get("/language-probe")
    def language_probe():
        return jsonify(
            lang=get_lang(),
            tagline=t("app.tagline"),
            formatted=t("sm.cluster_note", n=3),
            resolved=resolve_lang(request.args.get("lang")),
        )

    client = app.test_client()
    english = client.get("/language-probe?lang=en").get_json()
    assert english["lang"] == EN
    assert english["tagline"] == "Ethical Web Scanner"
    assert english["formatted"].startswith("3 elements grouped")
    assert english["resolved"] == "en"

    # The selection is session-persisted, so the query parameter is no longer
    # required on the next request.
    persisted = client.get("/language-probe").get_json()
    assert persisted["lang"] == EN
    assert persisted["resolved"] == "en"
    assert client.get("/language-probe?lang=invalid").get_json()["resolved"] == "en"

    arabic = client.get("/language-probe?lang=ar").get_json()
    assert arabic["lang"] == "ar"
    assert arabic["tagline"] == "منصة الفحص الأخلاقي"


def test_known_server_messages_and_report_warnings_are_translated_in_english_mode():
    app = Flask(__name__)
    app.config.update(TESTING=True, SECRET_KEY="translation-test-secret")
    register_i18n(app)

    @app.get("/message-probe")
    def message_probe():
        return jsonify(
            success=translate_message("تم التحقق بنجاح!"),
            partial_report=translate_message(
                "اكتمل الفحص بحالة جزئية؛ راجع فجوات التغطية والمحركات التي لم تُنفّذ قبل اعتماد النتيجة."
            ),
            no_findings=translate_message(
                "لم تُرصد ثغرات ضمن نطاق واختبارات هذه الجلسة. هذا لا يثبت خلو التطبيق بالكامل."
            ),
        )

    client = app.test_client()
    response = client.get("/message-probe?lang=en").get_json()
    assert response["success"] == "Verification completed successfully!"
    assert response["partial_report"].startswith("The scan ended partially.")
    assert response["no_findings"].startswith("No vulnerabilities were observed")
