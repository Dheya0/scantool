"""[V8] اختبار دخان الوحدات — الاستيراد والتسجيل في السجل المركزي.

يتحقق أن:
  1. حزمة الوحدات تُستورد دون أخطاء (كل التبعيات الحقيقية مغطاة).
  2. وحدات V8 الجديدة الست مسجلة فعلاً (التحميل الديناميكي يعمل).
  3. الوحدات الأساسية القديمة سليمة (لم نكسر الأساس).
"""

import logging

logging.disable(logging.CRITICAL)  # كتم تحذيرات المحمّل الديناميكي أثناء الاختبار

from scanner import modules  # noqa: E402

V8_MODULES = [
    'DeepDiscoveryModule',
    'GraphQLSecurityModule',
    'JWTSecurityModule',
    'RequestSmugglingModule',
    'CachePoisoningModule',
    'DOMXSSModule',
]


WAVE1_MODULES = [
    'NoSQLInjectionModule',
    'OpenRedirectModule',
    'ParameterMiningModule',
    'RaceConditionModule',
    'ModernAttackSurfaceModule',
]

CORE_MODULES = [
    'SQLInjectionModuleV5',
    'XSSModuleV5',
    'SSRFModule',
    'XXEModule',
    'SSTIModule',
    'LFIModule',
    'CommandInjectionModule',
    'UniversalCrawlerModule',
    'UniversalApplicationSurfaceModule',
    'AccessControlModule',
]


def test_registry_loads_all_v8_modules():
    for name in V8_MODULES:
        assert name in modules.MODULES, f"وحدة {name} غير مسجلة!"


def test_registry_preserves_core_modules():
    for name in CORE_MODULES:
        assert name in modules.MODULES, f"وحدة أساسية {name} فقدت!"


def test_registry_size():
    # 21 قديمة + 6 موجة V8 + 4 موجة أولى = 31 (AIRecon اختيارية)
    assert len(modules.MODULES) >= 30, f"عدد الوحدات المسجلة غير متوقع: {len(modules.MODULES)}"


def test_registry_loads_wave1_modules():
    for name in WAVE1_MODULES:
        assert name in modules.MODULES, f"وحدة {name} غير مسجلة!"


def test_universal_application_surface_module_is_registered_after_crawl():
    cls = modules.MODULES.get("UniversalApplicationSurfaceModule")
    assert cls is not None
    assert getattr(cls, "PHASE", None) == 3


def test_passive_technology_fingerprint_module_is_registered():
    cls = modules.MODULES.get("FingerprintModule")
    assert cls is not None
    assert getattr(cls, "IS_PASSIVE", False) is True


def test_phases_are_valid():
    for name, cls in modules.MODULES.items():
        assert 1 <= getattr(cls, 'PHASE', 4) <= 5, f"{name}: PHASE خارج مراحل المحرك"


def test_registry_diagnostics_are_structured_and_secret_free():
    diagnostics = modules.get_registry_diagnostics()

    assert diagnostics["registered_count"] == len(modules.MODULES)
    assert diagnostics["registered_modules"] == sorted(modules.MODULES)
    assert isinstance(diagnostics["healthy"], bool)
    assert isinstance(diagnostics["import_failures"], list)
    for failure in diagnostics["import_failures"]:
        assert set(failure) == {"module", "error_type", "reason"}
        assert failure["reason"] == "import_failed"


def test_registry_contains_only_concrete_module_classes():
    assert "ScannerModule" not in modules.MODULES
    for name, cls in modules.MODULES.items():
        assert cls is not modules.ScannerModule
        assert cls.__module__.startswith("scanner.modules.")


def test_threat_intel_without_provider_keys_is_reported_as_skipped(monkeypatch):
    import logging
    from scanner.modules.ThreatIntelModule import ThreatIntelModule

    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    module = object.__new__(ThreatIntelModule)
    module.otx_api_key = None
    module.vt_api_key = None
    module.logger = logging.getLogger("test.threat-intel")

    outcome = module.run()

    assert outcome["module_status"] == "skipped"
    assert outcome["reason_code"] == "threat_intel_credentials_missing"


def test_threat_intel_without_cve_indicators_reports_a_valid_noop(monkeypatch):
    import logging
    from scanner.modules.ThreatIntelModule import ThreatIntelModule

    monkeypatch.setenv("OTX_API_KEY", "test-otx-key")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    module = object.__new__(ThreatIntelModule)
    module.otx_api_key = "test-otx-key"
    module.vt_api_key = None
    module.logger = logging.getLogger("test.threat-intel")
    module.context = type("Context", (), {"vulnerabilities": []})()

    outcome = module.run()

    assert outcome["module_status"] == "completed"
    assert outcome["reason_code"] == "no_cve_indicators"
