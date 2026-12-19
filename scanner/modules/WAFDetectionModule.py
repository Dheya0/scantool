# /scanner/modules/WAFDetectionModule.py
"""Low-impact edge/WAF fingerprinting.

This module observes one ordinary in-scope GET response. It does not send
attack payloads, spoof scanner identities, retry denied responses, or attempt
to bypass a CDN/WAF challenge. Origin details are reported only when the
public response actually exposes them.
"""

from __future__ import annotations

import re
from typing import Any

from ..base_module import ScannerModule


class WAFDetectionModule(ScannerModule):
    PHASE = 1
    MAX_BODY_SAMPLE = 96 * 1024

    _HEADER_SIGNATURES = (
        ("cf-ray", "Cloudflare", "edge"),
        ("cf-mitigated", "Cloudflare", "waf"),
        ("x-sucuri-id", "Sucuri", "waf"),
        ("x-iinfo", "Imperva", "waf"),
        ("x-waf-event-info", "Reblaze", "waf"),
        ("x-amzn-waf-action", "AWS WAF", "waf"),
        ("x-amzn-waf-rule-id", "AWS WAF", "waf"),
        ("x-mod-security", "ModSecurity", "waf"),
        ("x-akamai-transformed", "Akamai", "edge"),
        ("akamai-grn", "Akamai", "edge"),
        ("x-amz-cf-id", "AWS CloudFront", "edge"),
    )
    _BODY_SIGNATURES = (
        ("attention required! | cloudflare", "Cloudflare"),
        ("just a moment...", "Cloudflare"),
        ("cf-chl-", "Cloudflare"),
        ("cloudflare ray id", "Cloudflare"),
        ("incapsula incident id", "Imperva"),
        ("powered by sucuri", "Sucuri"),
        ("mod_security", "ModSecurity"),
        ("aws waf", "AWS WAF"),
    )
    _CHALLENGE_MARKERS = (
        "verify you are human",
        "checking your browser",
        "check the box to proceed",
        "enable javascript and cookies to continue",
        "security challenge",
        "complete the security check",
    )
    _BLOCK_PAGE_MARKERS = (
        "request blocked",
        "access denied",
        "web application firewall",
        "your request has been blocked",
        "firewall rule",
    )

    @staticmethod
    def _normalise_headers(headers: Any) -> dict[str, str]:
        if not hasattr(headers, "items"):
            return {}
        return {
            str(key).strip().casefold(): str(value).strip()[:512]
            for key, value in headers.items()
            if key is not None and value is not None
        }

    @staticmethod
    def _safe_hint(value: str) -> str:
        value = re.sub(r"[\\r\\n\\x00-\\x1f]", " ", str(value or ""))
        return value[:160]

    def _fingerprint(self, response) -> dict:
        headers = self._normalise_headers(getattr(response, "headers", {}))
        status = int(getattr(response, "status_code", 0) or 0)
        body = ""
        try:
            body = str(getattr(response, "text", "") or "")[: self.MAX_BODY_SAMPLE].casefold()
        except Exception:
            body = ""

        provider_signals = {}
        provider_layers = {}
        for header_name, provider, layer in self._HEADER_SIGNATURES:
            value = headers.get(header_name, "")
            if not value:
                continue
            provider_signals.setdefault(provider, []).append(header_name)
            provider_layers.setdefault(provider, set()).add(layer)

        server = headers.get("server", "")
        server_lower = server.casefold()
        if "cloudflare" in server_lower:
            provider_signals.setdefault("Cloudflare", []).append("server")
            provider_layers.setdefault("Cloudflare", set()).add("edge")
        elif "akamai" in server_lower:
            provider_signals.setdefault("Akamai", []).append("server")
            provider_layers.setdefault("Akamai", set()).add("edge")
        elif "sucuri" in server_lower:
            provider_signals.setdefault("Sucuri", []).append("server")
            provider_layers.setdefault("Sucuri", set()).add("waf")

        for marker, provider in self._BODY_SIGNATURES:
            if marker in body:
                provider_signals.setdefault(provider, []).append("response_body")
                provider_layers.setdefault(provider, set()).add("waf")

        providers = sorted(
            provider_signals,
            key=lambda name: (
                0 if "waf" in provider_layers.get(name, set()) else 1,
                name.casefold(),
            ),
        )
        edge_provider = next(
            (name for name in providers if "edge" in provider_layers.get(name, set())),
            providers[0] if providers else "",
        )
        waf_provider = next(
            (name for name in providers if "waf" in provider_layers.get(name, set())),
            "",
        )

        cloudflare_challenge = (
            headers.get("cf-mitigated", "").casefold() == "challenge"
            or (
                edge_provider == "Cloudflare"
                and any(
                    marker in body
                    for marker in (
                        "just a moment...",
                        "attention required! | cloudflare",
                        "cf-chl-",
                        "verify you are human",
                        "checking your browser",
                    )
                )
            )
        )
        generic_challenge = any(marker in body for marker in self._CHALLENGE_MARKERS)
        generic_block_page = any(marker in body for marker in self._BLOCK_PAGE_MARKERS)
        block_status = status in {403, 406, 429, 503, 520, 521, 522, 524, 1020}
        edge_block_observed = bool(
            (block_status and (providers or generic_challenge or generic_block_page))
            or (generic_block_page and providers)
        )
        challenge_observed = bool(cloudflare_challenge or (generic_challenge and block_status))

        origin_headers = {}
        for name in ("x-powered-by", "x-aspnet-version", "x-generator", "via"):
            if headers.get(name):
                origin_headers[name] = self._safe_hint(headers[name])
        if server and not any(token in server_lower for token in ("cloudflare", "akamai", "sucuri")):
            origin_headers["server"] = self._safe_hint(server)

        if challenge_observed:
            response_classification = "challenge_page"
        elif edge_block_observed:
            response_classification = "edge_or_waf_block"
        elif providers:
            response_classification = "edge_signature_observed"
        elif block_status:
            response_classification = "access_denied_or_filtered_response"
        else:
            response_classification = "no_edge_block_observed"

        if origin_headers:
            origin_visibility = "public_origin_hints_visible"
        elif edge_provider:
            origin_visibility = "masked_or_not_disclosed_by_edge"
        else:
            origin_visibility = "not_determined"

        if waf_provider or challenge_observed:
            confidence = "high"
        elif providers or (block_status and generic_challenge):
            confidence = "medium"
        elif block_status:
            confidence = "low"
        else:
            confidence = "none"

        signals = [
            f"header:{header}"
            for provider in providers
            for header in provider_signals.get(provider, [])
        ]
        if challenge_observed:
            signals.append("response:challenge")
        if block_status:
            signals.append(f"http_status:{status}")

        return {
            "status": "observed",
            "http_status": status,
            "edge_provider": edge_provider or None,
            "waf_provider": waf_provider or None,
            "provider_candidates": providers[:8],
            "confidence": confidence,
            "challenge_observed": challenge_observed,
            "cloudflare_challenge_observed": cloudflare_challenge,
            "edge_block_observed": edge_block_observed,
            "response_classification": response_classification,
            "origin_visibility": origin_visibility,
            "origin_hints": origin_headers,
            "signals": sorted(set(signals))[:24],
            "active_bypass_attempted": False,
            "attack_payloads_sent": False,
            "requests_used_for_fingerprint": 1,
            "interpretation": (
                "The edge returned a challenge or block response. The scanner records the limitation and does not attempt to evade it."
                if challenge_observed or edge_block_observed
                else (
                    "An edge/CDN signature is visible. The origin technology is not inferred unless the response exposes a direct hint."
                    if providers
                    else "No edge/WAF signature was confirmed from this response."
                )
            ),
        }

    def run(self):
        self.logger.info("Starting low-impact WAF/CDN fingerprinting.")
        target = str(getattr(self.context, "target_url", "") or "").strip()
        if not target:
            return

        # One ordinary bodyless GET: no payloads, browser impersonation, or retries.
        response = self.context.make_request(
            "GET",
            target,
            timeout=min(max(int(self.context.options.get("timeout", 10)), 5), 15),
            allow_redirects=True,
            passive_discovery=True,
        )
        if response is None:
            summary = {
                "status": "unavailable",
                "response_classification": "no_http_response",
                "reason_code": "baseline_request_unavailable",
                "active_bypass_attempted": False,
                "attack_payloads_sent": False,
                "requests_used_for_fingerprint": 1,
                "interpretation": (
                    "No ordinary HTTP response was available for edge fingerprinting. "
                    "The scanner does not retry or bypass network/WAF controls."
                ),
            }
            self.context.set_shared_data("waf_assessment", summary)
            self.logger.info("WAF/CDN fingerprinting unavailable; no bypass or retry was attempted.")
            return

        summary = self._fingerprint(response)
        self.context.set_shared_data("waf_assessment", summary)

        detected = summary.get("waf_provider") or summary.get("edge_provider")
        if detected:
            technologies = self.context.get_shared_data("technologies", {}) or {}
            if not isinstance(technologies, dict):
                technologies = {}
            technologies["waf" if summary.get("waf_provider") else "edge"] = detected
            self.context.set_shared_data("technologies", technologies)

        if (
            summary.get("waf_provider")
            or summary.get("challenge_observed")
            or summary.get("edge_block_observed")
        ):
            self.context.add_vulnerability(
                name=f"Edge/WAF response observed: {detected or 'Unidentified protection layer'}",
                severity="Info",
                description=(
                    "An externally observable edge/WAF signature or block/challenge response was detected. "
                    "This is environmental security information, not a vulnerability finding. "
                    "The scanner did not attempt to bypass the protection."
                ),
                cwe="CWE-693",
                remediation=(
                    "For an authorized assessment, coordinate a documented test window or a narrowly scoped "
                    "allow rule with the site owner/WAF administrator. Keep the protection enabled; do not "
                    "treat an edge challenge as evidence that the origin is vulnerable or unavailable."
                ),
                evidence={
                    "edge_provider": summary.get("edge_provider"),
                    "waf_provider": summary.get("waf_provider"),
                    "http_status": summary.get("http_status"),
                    "confidence": summary.get("confidence"),
                    "challenge_observed": summary.get("challenge_observed"),
                    "origin_visibility": summary.get("origin_visibility"),
                    "signals": summary.get("signals", []),
                    "active_bypass_attempted": False,
                    "attack_payloads_sent": False,
                },
            )

        self.logger.info(
            "WAF/CDN fingerprint result: %s",
            summary.get("response_classification"),
        )
