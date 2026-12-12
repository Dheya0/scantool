"""Evidence-derived API specification candidate discovery contracts."""
from urllib.parse import urlparse

from scanner.modules.APIDiscoveryModule import APIDiscoveryModule


class FakeContext:
    target_url = "https://app.example/"
    options = {}

    def __init__(self):
        self.shared = {
            "openapi_documents": [
                {"url": "https://app.example/contracts/internal-contract"},
            ],
            "api_schemas": [],
            "api_documentation": [],
            "api_spec_urls": [],
            "js_endpoints": {
                "https://app.example/openapi/generated.yaml?signature=private",
                "https://outside.example/openapi.json",
                "https://app.example/api/orders",
                "https://app.example/swagger/v1/swagger.json",
            },
            "apis_found": {"https://app.example/v3/api-docs"},
            "urls_found": {
                "https://app.example/assets/app.js",
                "https://app.example/docs",
                "https://user:secret@app.example/openapi.json",
            },
        }

    def get_shared_data(self, key, default=None):
        return self.shared.get(key, default)

    def is_in_scope(self, url):
        try:
            parsed = urlparse(url)
            return parsed.scheme in {"http", "https"} and parsed.hostname == "app.example"
        except (TypeError, ValueError):
            return False


def _module(context):
    module = APIDiscoveryModule.__new__(APIDiscoveryModule)
    module.context = context
    module.common_api_paths = [
        "/openapi.json", "/swagger.json", "/v3/api-docs",
    ]
    module.max_spec_candidates = 20
    return module


def test_api_discovery_combines_standard_and_evidence_derived_spec_urls():
    context = FakeContext()
    candidates = _module(context)._candidate_spec_urls()

    assert "https://app.example/openapi.json" in candidates
    assert "https://app.example/swagger.json" in candidates
    assert "https://app.example/contracts/internal-contract" in candidates
    assert "https://app.example/swagger/v1/swagger.json" in candidates
    assert "https://app.example/v3/api-docs" in candidates
    assert "https://app.example/openapi/generated.yaml" in candidates
    assert not any("outside.example" in url for url in candidates)
    assert not any("user:secret" in url or "signature=" in url for url in candidates)
    assert "https://app.example/api/orders" not in candidates
    assert "https://app.example/docs" not in candidates


def test_api_spec_url_classifier_accepts_contract_names_not_ordinary_routes():
    classifier = APIDiscoveryModule._looks_like_api_spec_url

    assert classifier("https://app.example/openapi.yaml")
    assert classifier("https://app.example/v3/api-docs")
    assert classifier("https://app.example/services/swagger.json")
    assert not classifier("https://app.example/api/orders")
    assert not classifier("https://app.example/account/settings")


def test_api_spec_candidate_count_is_bounded():
    context = FakeContext()
    context.shared["openapi_documents"] = [
        {"url": f"https://app.example/contracts/spec-{index}"}
        for index in range(200)
    ]
    module = _module(context)
    module.max_spec_candidates = 12

    candidates = module._candidate_spec_urls()

    assert len(candidates) <= 12
