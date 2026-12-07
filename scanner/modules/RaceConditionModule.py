# /scanner/modules/RaceConditionModule.py

import re
import threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext
from ..safe_assessment import is_safe_assessment


class RaceConditionModule(ScannerModule):
    """
    [تطوير 2026-12] كشف سباقات الحالة (Race Conditions / TOCTOU) — ثغرة
    إضافات الرصيد/الكوبونات/الحجز الكلاسيكية في المنطق التجاري.

    الأسلوب (صادق ومحافظ عمداً):
    - نقاط الفحص: نماذج POST فقط (عمليات تغيير حالة) بحد أقصى نقطتين لكل
      فحص — احتراماً للهدف وإنتاجاً نظيفاً.
    - إرسال 8 طلبات متطابقة متزامنة (حاجز خيوط threading.Barrier لأقصى
      تزامن ممكن ضمن حدود HTTP/1.1 المتسلسل — أقرب ما يمكن لأسلوب
      single-packet بدون HTTP/2).
    - القرار: نفس الطلب المتزامن ينتج استجابتين مختلفتين جوهرياً (مثل نجاح
      مرة و"مستخدم مسبقاً" سبع مرات) بينما 8 طلبات متسلسلة بنفس البيانات
      تنتج استجابات متطابقة → سلوك سباق محتمل، ثقة Low ويتطلب تحققاً يدوياً
      لأن الفروق قد تكون شرعية في بعض التدففق (لا نعلنها Critical عمداً).
    """
    PHASE = 4

    BURST_SIZE = 8
    MAX_ENDPOINTS = 2

    def __init__(self: 'RaceConditionModule', context: ScanContext):
        super().__init__(context)
        self.max_workers = self.BURST_SIZE

    def run(self):
        self.logger.info("Starting Race Condition module (ethical, POST-only)...")
        options = self.context.options or {}
        active_fixture_enabled = (
            options.get("race_condition_active_enabled") is True
            and options.get("race_condition_isolated_fixture") is True
        )
        if is_safe_assessment(options) or not active_fixture_enabled:
            self._inventory_race_review_candidates()
            if not is_safe_assessment(options):
                self.logger.info(
                    "Active race testing skipped: an explicit isolated fixture and active-test opt-in are required."
                )
            return

        # State-changing concurrency probes require both an explicit opt-in and
        # an isolated synthetic fixture, independent of the global scan mode.
        post_points = [p for p in self._collect_injection_points()
                       if str(p.get('method', '')).lower() in {'post', 'put', 'patch'}][:self.MAX_ENDPOINTS]
        if not post_points:
            self.logger.info("No state-changing (POST) endpoints found for race testing.")
            return

        for point in post_points:
            self._test_race_point(point)

        self.logger.info("Race Condition module finished.")

    @staticmethod
    def _classify_stateful_operation(point: Dict[str, Any]) -> tuple[bool, list[str]]:
        """Infer possible TOCTOU semantics from API metadata, route and field vocabulary."""
        context = point.get("context", {}) or {}
        operation = context.get("operation", {})
        operation = operation if isinstance(operation, dict) else {}
        operation_type = str(
            context.get("operation_type")
            or context.get("graphql_operation")
            or operation.get("operation_type")
            or operation.get("type")
            or ""
        ).strip().casefold()

        route_tokens = {
            token.casefold()
            for token in re.split(r"[/_.\-]+", urlparse(
                str(point.get("url", ""))
            ).path or "")
            if token
        }
        stateful_route_tokens = {
            "create", "update", "delete", "remove", "destroy", "transfer",
            "checkout", "purchase", "redeem", "claim", "reserve", "booking",
            "confirm", "approve", "cancel", "submit", "apply", "consume",
            "increment", "decrement", "withdraw", "deposit", "charge",
        }
        business_field_tokens = {
            "amount", "balance", "quantity", "qty", "coupon", "discount",
            "stock", "inventory", "booking", "reservation", "seat", "ticket",
            "wallet", "credit", "debit", "order", "cart", "transfer",
            "redeem", "claim", "reserve", "idempotencykey",
        }

        reasons = []
        if operation_type in {"mutation", "write", "stateful", "action"}:
            reasons.append(f"api_operation:{operation_type}")
        route_matches = sorted(route_tokens.intersection(stateful_route_tokens))
        if route_matches:
            reasons.extend(f"route_action:{item}" for item in route_matches)

        names = {str(point.get("param", ""))}
        field = context.get("field", {})
        if isinstance(field, dict):
            names.update(
                str(field.get(key, ""))
                for key in ("name", "property", "key")
                if field.get(key)
            )
        for item in context.get("inputs", []) or []:
            if isinstance(item, dict) and item.get("name"):
                names.add(str(item["name"]))

        field_matches = set()
        for name in names:
            tokens = {
                token.casefold()
                for token in re.split(r"[/_.\-]+", name)
                if token
            }
            field_matches.update(tokens.intersection(business_field_tokens))
        reasons.extend(f"business_field:{item}" for item in sorted(field_matches))

        # Explicit read/query semantics with no stateful signal is not a race target.
        stateful = bool(reasons) and operation_type not in {
            "query", "read", "read_only", "readonly"
        }
        return stateful, reasons

    def _inventory_race_review_candidates(self):
        """Map concurrency-sensitive operations without replaying state-changing requests."""
        candidates = []
        seen = set()
        for point in self._collect_injection_points():
            method = str(point.get("method", "GET")).upper()
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                continue
            stateful, reasons = self._classify_stateful_operation(point)
            if not stateful:
                continue

            parsed = urlparse(str(point.get("url", "")))
            key = (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                method,
                str(point.get("param", "")),
            )
            if key in seen:
                continue
            seen.add(key)

            context = point.get("context", {}) or {}
            operation_id = context.get("operation_id")
            operation_summary = context.get("operation_summary")
            candidate = {
                "url": f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
                "method": method,
                "parameter": str(point.get("param", "")),
                "operation_id": operation_id,
                "operation_summary": operation_summary,
                "stateful_signals": reasons,
                "candidate_only": True,
                "race_requests_sent": False,
                "state_change_attempted": False,
                "requires_isolated_test_fixture": True,
            }
            candidates.append(candidate)

        self.context.set_shared_data("race_condition_review_candidates", candidates)
        summary = {
            "mode": "read_only_toctou_surface_analysis",
            "endpoints_discovered": len(candidates),
            "candidate_count": len(candidates),
            "concurrent_requests_sent": 0,
            "sequential_state_changes_sent": 0,
            "state_change_attempted": False,
            "isolated_fixture_required_for_active_validation": True,
        }
        self.context.set_shared_data("race_condition_adaptive_summary", summary)

        for candidate in candidates[:self.MAX_ENDPOINTS * 5]:
            self.context.add_vulnerability(
                name="Race Condition / TOCTOU Review Candidate",
                severity="Info",
                description=(
                    "The API operation or its business fields suggest a concurrency-sensitive "
                    "state transition. The scanner mapped the endpoint and its likely invariant "
                    "but did not replay or parallelize the request. Active race validation requires "
                    "synthetic records and an isolated test fixture."
                ),
                cwe="CWE-362",
                remediation=(
                    "Make the read-check-write sequence atomic. Use database transactions, row-level "
                    "locking, unique constraints, optimistic version checks, and idempotency keys as "
                    "appropriate to the business invariant."
                ),
                evidence={
                    "url": candidate["url"],
                    "method": candidate["method"],
                    "parameter": candidate["parameter"],
                    "operation_id": candidate["operation_id"],
                    "operation_summary": candidate["operation_summary"],
                    "stateful_signals": candidate["stateful_signals"],
                    "candidate_only": True,
                    "concurrent_requests_sent": 0,
                    "state_change_attempted": False,
                    "requires_isolated_test_fixture": True,
                },
                confidence=0.40,
            )

        self.logger.info(
            "Read-only race-condition inventory completed: %s candidate operation(s); no state changes sent.",
            len(candidates),
        )

    def _test_race_point(self, point: Dict[str, Any]):
        benign = {inp.get('name'): 'race-probe-value' for inp in point['context'].get('inputs', [])
                  if inp.get('name')}

        # خط أساس تسلسلي: 4 طلبات متتالية — يجب أن تكون متطابقة تماماً
        baseline_bodies = []
        for _ in range(4):
            resp = self.context.make_request('post', point['url'], data=benign)
            baseline_bodies.append((resp.status_code, (resp.text or '')[:400]) if got_response(resp) else (0, ''))
        if len(set(baseline_bodies)) > 1:
            # نقطة غير مستقرة أصلاً (عشوائية/دورانية) — لا يمكن البناء عليها
            self.logger.debug(f"Endpoint {point['url']} unstable at baseline; skipping.")
            return
        if baseline_bodies[0][1] == '':
            return

        # دفعة متزامنة عبر حاجز خيوط
        barrier = threading.Barrier(self.BURST_SIZE)
        results = [None] * self.BURST_SIZE

        def fire(idx: int):
            try:
                barrier.wait(timeout=5)
                resp = self.context.make_request('post', point['url'], data=benign)
                if got_response(resp):
                    results[idx] = (resp.status_code, (resp.text or '')[:400])
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=self.BURST_SIZE) as ex:
            for i in range(self.BURST_SIZE):
                ex.submit(fire, i)

        valid = [r for r in results if r]
        if len(valid) < self.BURST_SIZE:
            return

        distinct = set(valid)
        if len(distinct) >= 2 and len(set(baseline_bodies)) == 1:
            outcomes = {}
            for status, body in valid:
                key = f"{status}/{hash(body) & 0xffffff:x}"
                outcomes[key] = outcomes.get(key, 0) + 1

            sample_a, sample_b = valid[0], valid[1] if valid[1] != valid[0] else next(v for v in valid if v != valid[0])

            self.context.add_vulnerability(
                name="Potential Race Condition (TOCTOU)",
                severity="Medium",
                description=(f"Simultaneous identical POSTs to '{point['url']}' produced "
                             f"{len(distinct)} distinct outcomes while sequential identical requests are stable. "
                             "State-changing logic that behaves differently under concurrency typically misses "
                             "server-side locking (double redemptions, balance overdraw, duplicate bookings)."),
                cwe="CWE-362",
                remediation=("Wrap state mutations in database transactions with row locks (SELECT ... FOR "
                             "UPDATE / unique constraints), or use idempotency keys. Never rely on "
                             "read-then-write sequences without atomicity."),
                evidence={
                    'url': point['url'],
                    'method': 'POST',
                    'parameter': ', '.join(point['context'].get('inputs', [{}])[0].get('name', '') for _ in [0]) or '-',
                    'burst_size': self.BURST_SIZE,
                    'outcome_distribution': json_dumps(outcomes),
                    'sample_outcome_a': f"{sample_a[0]}: {sample_a[1][:150]}",
                    'sample_outcome_b': f"{sample_b[0]}: {sample_b[1][:150]}",
                    'proof': ("Parallel identical requests diverge; sequential identical requests do not. "
                              "Manual business-context confirmation is recommended.")
                },
                confidence='Low'
            )


def json_dumps(d) -> str:
    import json as _json
    try:
        return _json.dumps(d)
    except Exception:
        return str(d)
