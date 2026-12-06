# /scanner/modules/RaceConditionModule.py

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List

from ..base_module import ScannerModule, got_response
from ..scan_context import ScanContext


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

        # نقاط POST فقط، بلا عمليات تسجيل دخول آلي
        post_points = [p for p in self._collect_injection_points()
                       if p['method'] == 'post'][:self.MAX_ENDPOINTS]
        if not post_points:
            self.logger.info("No state-changing (POST) endpoints found for race testing.")
            return

        for point in post_points:
            self._test_race_point(point)

        self.logger.info("Race Condition module finished.")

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
