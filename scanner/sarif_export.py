# /scanner/sarif_export.py
"""
تصدير النتائج بصيغة SARIF 2.1.0 (Static Analysis Results Interchange Format).

SARIF هو معيار OASIS المقبول من GitHub Code Scanning وAzure DevOps وغيرها،
وهو ما يحوّل مخرجات المنصة إلى نتائج قابلة للعرض المباشر في CI/CD.

المبادئ:
- المُدخل حزمة التصدير الآمنة (`_build_safe_export_bundle`) — أي أن نفس قواعد
  إخفاء الأسرار (أجسام الطلبات/الاستجابات، القيم المُختبِرة، الاستعلامات،
  المسارات) تنطبق تلقائياً على SARIF لأننا لا نعيد قراءة النتائج الخام أبداً.
- مستوى النتيجة (level): Critical/High → "error"، Medium → "warning"،
  Low/Info → "note".
- القواعد (rules): واحدة لكل CWE إن وُجد، وإلا لكل اسم نتيجة مستقر مُعرَّف
  بأمان (id قصير من SHA-256 للاسم) — لا نضع نصاً حراً من الهدف في المعرفات.
- partialFingerprints: بصمة مستقرة من finding_id إن توفرت، أو من هاش
  (الاسم + CWE + أصل الشاهد) كي تظل النتائج نفسها مُدمجة عبر الفحوصات.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "informational": "note",
    "none": "none",
}

_SEVERITY_TO_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.0",
    "low": "2.5",
    "info": "0.0",
    "informational": "0.0",
    "none": "0.0",
}

_RULE_ID_SAFE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _finding_level(severity: str) -> str:
    return _SEVERITY_TO_LEVEL.get((severity or "").strip().lower(), "note")


def _finding_security_severity(severity: str) -> str:
    return _SEVERITY_TO_SECURITY_SEVERITY.get(
        (severity or "").strip().lower(), "0.0"
    )


def _stable_short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _rule_id(cwe: str, name: str) -> str:
    """معرف قاعدة ثابت وقانوني: CWE عند توفره، وإلا هاش قصير للاسم."""
    if cwe and _RULE_ID_SAFE.match(cwe):
        return cwe
    return "SCANTOOL-" + _stable_short_hash((name or "finding").lower())


def _safe_text(value: Any, max_length: int = 512) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", "").strip()
    if len(text) > max_length:
        text = text[: max_length - 1] + "…"
    return text


def _build_rule(finding: Dict[str, Any]) -> Dict[str, Any]:
    """بناء تعريف قاعدة SARIF لنتيجة واحدة (مع تصنيف المعايير إن توفر)."""
    name = _safe_text(finding.get("name"), max_length=200) or "Security finding"
    cwe = _safe_text(finding.get("cwe"), max_length=20) or None
    rule_id = _rule_id(cwe, name)

    help_uri = (
        f"https://cwe.mitre.org/data/definitions/{cwe.split('-', 1)[1]}.html"
        if cwe and cwe.startswith("CWE-") and cwe.split("-", 1)[1].isdigit()
        else "https://owasp.org/Top10/"
    )

    properties: Dict[str, Any] = {}
    compliance = finding.get("compliance") if isinstance(finding.get("compliance"), dict) else {}
    owasp = compliance.get("owasp_2021") if isinstance(compliance.get("owasp_2021"), dict) else None
    if owasp and owasp.get("id"):
        properties["owasp-2021"] = owasp["id"]
    # قد تكون الفصول قائمة معرفات نصية (صيغة الحزمة الآمنة) أو كائنات كاملة.
    wstg_ids = []
    for chapter in (compliance.get("wstg") or []):
        if isinstance(chapter, dict) and chapter.get("id"):
            wstg_ids.append(str(chapter["id"]))
        elif isinstance(chapter, str) and chapter.strip():
            wstg_ids.append(chapter.strip())
    if wstg_ids:
        properties["wstg"] = wstg_ids

    rule: Dict[str, Any] = {
        "id": rule_id,
        "name": _safe_text(name, max_length=120).replace(" ", "-") or "finding",
        "shortDescription": {"text": _safe_text(name, max_length=180)},
        "defaultConfiguration": {
            "level": _finding_level(_safe_text(finding.get("severity"), max_length=20))
        },
        "properties": {
            "security-severity": _finding_security_severity(
                _safe_text(finding.get("severity"), max_length=20)
            ),
            "tags": ["security"],
        },
        "helpUri": help_uri,
    }
    if properties:
        rule["properties"].update(properties)
    return rule


def _build_result(finding: Dict[str, Any], rule_index: int, rule_id: str) -> Dict[str, Any]:
    """بناء نتيجة SARIF واحدة (result) من نتيجة آمنة قابلة للتصدير."""
    name = _safe_text(finding.get("name"), max_length=200) or "Security finding"
    description = _safe_text(finding.get("description"), max_length=400)
    severity = _safe_text(finding.get("severity"), max_length=20) or "Info"
    confidence = finding.get("confidence")

    message_text = name if not description else f"{name}: {description}"

    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    # الأصل آمن مسبقاً (بلا اعتمادات/مسارات/استعلامات) من طبقة حزمة التصدير.
    origin = _safe_text(evidence.get("url"), max_length=512)

    result: Dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": _finding_level(severity),
        "message": {"text": message_text},
        "properties": {
            "severity": severity.title() or "Info",
        },
    }

    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        result["properties"]["confidence"] = round(float(confidence), 3)

    if origin:
        result["locations"] = [{
            "physicalLocation": {
                "artifactLocation": {
                    "uri": origin,
                },
            },
        }]

    # بصمة جزئية مستقرة: تُمكّن GitHub من دمج النتائج نفسها بين الفحوصات.
    fingerprint_source = "|".join(
        (
            str(finding.get("finding_id") or ""),
            rule_id,
            origin,
        )
    )
    result["partialFingerprints"] = {
        "scantool/finding/v1": _stable_short_hash(fingerprint_source),
    }
    return result


def build_sarif_log(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """بناء سجل SARIF 2.1.0 كامل من حزمة التصدير الآمنة.

    يتوقع أن تكون النتائج قد مرت بمصفاة الأمان (`_build_safe_export_bundle`)
    قبل الاستدعاء — هذه الدالة لا تتعامل مع البيانات الخام إطلاقاً.
    """
    findings: List[Dict[str, Any]] = [
        item for item in (bundle.get("findings") or []) if isinstance(item, dict)
    ]

    rules: List[Dict[str, Any]] = []
    rule_index_by_id: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []

    scan_info = bundle.get("scan") if isinstance(bundle.get("scan"), dict) else {}
    automation_id = _safe_text(scan_info.get("scan_id"), max_length=64)

    for finding in findings:
        rule = _build_rule(finding)
        rule_id = rule["id"]
        if rule_id not in rule_index_by_id:
            rule_index_by_id[rule_id] = len(rules)
            rules.append(rule)
        results.append(_build_result(finding, rule_index_by_id[rule_id], rule_id))

    tool_configuration = {
        "name": "ethical-security-scanner",
        "version": "1.0.0",
        "semanticVersion": "1.0.0",
        "informationUri": "https://github.com/Dheya0/scantool",
    }

    automation_properties: Dict[str, Any] = {}
    if automation_id:
        automation_properties["scan-status"] = _safe_text(
            scan_info.get("status"), max_length=20
        )

    compliance = bundle.get("compliance")
    if isinstance(compliance, dict):
        # وسم التشغيل بملخص المعايير دون أي محتوى حساس (معرفات فقط).
        summary = compliance.get("owasp_2021")
        if isinstance(summary, dict) and isinstance(summary.get("categories"), dict):
            automation_properties["owasp-2021-categories"] = sorted(
                summary["categories"].keys()
            )

    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                **tool_configuration,
                "rules": rules,
            },
        },
        "columnKind": "unicodeCodePoints",
        "results": results,
    }

    if automation_id or automation_properties:
        automation_details: Dict[str, Any] = {}
        if automation_id:
            automation_details["id"] = f"scantool/{automation_id}/"
        if automation_properties:
            automation_details["properties"] = automation_properties
        run["automationDetails"] = automation_details

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }
