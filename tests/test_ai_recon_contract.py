"""AI Recon provider contract tests; no live Gemini credentials or network calls are used."""

import importlib
import json
from types import SimpleNamespace

ai_module = importlib.import_module("scanner.modules.AIReconModule")
AIReconModule = ai_module.AIReconModule


def test_ai_recon_uses_current_gemini_client_and_returns_nested_analysis(monkeypatch):
    expected = {
        "summary_ar": "تطبيق تجريبي بصفحة تسجيل دخول.",
        "potential_tech": ["Flask", "Bootstrap"],
        "recommended_modules": ["SQLInjectionModuleV5"],
    }

    class FakeModels:
        def generate_content(self, *, model, contents):
            assert model == "gemini-3.8-flash"
            assert any("صفحة تسجيل دخول تجريبية" in item for item in contents if isinstance(item, str))
            return SimpleNamespace(text=json.dumps(expected, ensure_ascii=False))

    class FakeClient:
        def __init__(self, *, api_key):
            assert api_key == "unit-test-api-key"
            self.models = FakeModels()

    class FakeGenAI:
        Client = FakeClient

    monkeypatch.setattr(ai_module, "genai", FakeGenAI())
    monkeypatch.setattr(ai_module, "GENAI_AVAILABLE", True)
    monkeypatch.setenv("GEMINI_API_KEY", "unit-test-api-key")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)

    context = SimpleNamespace(
        target_url="https://example.test/",
        selenium_driver=None,
        make_request=lambda *_args, **_kwargs: SimpleNamespace(
            text="<html><body>صفحة تسجيل دخول تجريبية</body></html>"
        ),
    )

    outcome = AIReconModule(context).run()

    assert outcome["module_status"] == "completed"
    assert outcome["analysis"] == expected


def test_ai_recon_reports_missing_key_without_calling_provider(monkeypatch):
    class FakeGenAI:
        @staticmethod
        def Client(**_kwargs):
            raise AssertionError("Gemini client must not be created without a key.")

    monkeypatch.setattr(ai_module, "genai", FakeGenAI())
    monkeypatch.setattr(ai_module, "GENAI_AVAILABLE", True)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    context = SimpleNamespace(target_url="https://example.test/")
    outcome = AIReconModule(context).run()

    assert outcome["module_status"] == "skipped"
    assert outcome["reason_code"] == "gemini_api_key_missing"
