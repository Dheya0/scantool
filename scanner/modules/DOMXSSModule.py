"""[V8 — وحدة جديدة] XSS في الـ DOM — تحليل ثابت مصدر→مصرف (Source-to-Sink).

المكمّل المنطقي لـ XSSModuleV5 (التي تختبر الحقن الفعلي عبر Selenium):
هذه الوحدة تقرأ ملفات JS المستهدفة والسكربتات المضمنة، وتبحث عن أسطر
تصل مصدر دخول مهاجم (location.hash / document.URL / postMessage...)
إلى مصرف HTML خطير (innerHTML / document.write / eval...).

الأسلوب صادق: إبلاغ "محتمل" فقط عند اجتماع المصدر والمصرف في نفس السطر
(أو نافذة ±1 سطر) مع مقتطف الشيفرة كدليل — بلا تشغيل متصفح ولا تعديل.
"""

import re
from urllib.parse import urljoin

from ..base_module import ScannerModule, got_response


class DOMXSSModule(ScannerModule):
    PHASE = 4

    MAX_JS_FILES = 25
    MAX_HTML_PAGES = 8
    MAX_FINDINGS = 15
    SNIPPET_LEN = 160

    # مصارف خطيرة: أي منها يفسّر HTML/JS من قيمة غير موثوقة
    SINKS = {
        'innerHTML': re.compile(r'\.innerHTML\s*='),
        'outerHTML': re.compile(r'\.outerHTML\s*='),
        'document.write': re.compile(r'document\s*\.\s*write(?:Ln)?\s*\('),
        'insertAdjacentHTML': re.compile(r'\.insertAdjacentHTML\s*\('),
        'eval': re.compile(r'\beval\s*\('),
        'new Function': re.compile(r'new\s+Function\s*\('),
        'setTimeout-string': re.compile(r'setTimeout\s*\(\s*["\'`]'),
        'setInterval-string': re.compile(r'setInterval\s*\(\s*["\'`]'),
        'location-assign': re.compile(r'location\s*\.\s*(?:assign|replace|href\s*=)\s*'),
        'jQuery-html': re.compile(r'\.(?:html|append|prepend|after|before)\s*\(\s*[^)\n]*\$'),
        'script-srcdoc': re.compile(r'\.srcdoc\s*='),
        'srcdoc': re.compile(r'srcdoc\s*='),
    }

    # مصادر دخول مهاجم
    SOURCES = {
        'location.hash': re.compile(r'location\s*\.\s*hash'),
        'location.search': re.compile(r'location\s*\.\s*search'),
        'location.pathname': re.compile(r'location\s*\.\s*pathname'),
        'document.URL': re.compile(r'document\s*\.\s*URL'),
        'document.referrer': re.compile(r'document\s*\.\s*referrer'),
        'window.name': re.compile(r'window\s*\.\s*name'),
        'postMessage': re.compile(r'\.onmessage\b|addEventListener\s*\(\s*["\'`]?message'),
        'URLSearchParams': re.compile(r'new\s+URLSearchParams'),
        'document.cookie': re.compile(r'document\s*\.\s*cookie'),
        'localStorage': re.compile(r'localStorage\s*\.\s*getItem'),
    }

    _INLINE_SCRIPT = re.compile(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', re.S | re.I)

    def run(self):
        self.logger.info("DOMXSS module: static source-to-sink analysis...")

        scripts = []  # قائمة (url، نص الشيفرة)

        # 1) ملفات JS المكتشفة
        js_urls = [u for u in list(self.context.get_shared_data('urls_found', set()))
                   if isinstance(u, str) and u.lower().split('?')[0].endswith('.js')][:self.MAX_JS_FILES]
        for js in js_urls:
            resp = self.context.make_request('get', js)
            if got_response(resp) and resp.status_code == 200 and resp.text:
                scripts.append((js, resp.text[:300000]))

        # 2) السكربتات المضمنة في صفحات HTML
        pages = [u for u in list(self.context.get_shared_data('urls_found', set()))
                 if isinstance(u, str) and not u.split('?')[0].lower().endswith(
                     ('.css', '.png', '.jpg', '.svg', '.woff', '.woff2', '.ico', '.js'))][:self.MAX_HTML_PAGES]
        for page in pages:
            resp = self.context.make_request('get', page)
            if not got_response(resp) or resp.status_code != 200 or not resp.text:
                continue
            for i, block in enumerate(self._INLINE_SCRIPT.findall(resp.text)):
                if len(block) > 80:
                    scripts.append((f"{page}#inline-{i}", block[:100000]))

        self.logger.info(f"DOMXSS: analyzing {len(scripts)} script block(s)...")

        findings = 0
        seen_pairs = set()
        for url, code in scripts:
            lines = code.split('\n')
            # الملفات المضغوطة (سطر واحد طويل) تُقسم نوافذ 400 حرف
            if len(lines) <= 2 and len(code) > 400:
                lines = [code[i:i + 400] for i in range(0, len(code), 400)]

            for idx, line in enumerate(lines):
                if findings >= self.MAX_FINDINGS:
                    break
                sinks_here = [name for name, rx in self.SINKS.items() if rx.search(line)]
                if not sinks_here:
                    continue
                sources_here = [name for name, rx in self.SOURCES.items() if rx.search(line)]
                if not sources_here:
                    # نافذة ±1: المصدر قريب جداً من المصرف (تمرير متغير وسيط)
                    window = '\n'.join(lines[max(0, idx - 1):idx + 2])
                    sources_here = [name for name, rx in self.SOURCES.items() if rx.search(window)]

                for sink in sinks_here:
                    for source in sources_here:
                        pair = (url, sink, source)
                        if pair in seen_pairs:
                            continue
                        seen_pairs.add(pair)
                        snippet = line.strip()[:self.SNIPPET_LEN]
                        self._report(url, sink, source, snippet, line_no=idx + 1)
                        findings += 1
            if findings >= self.MAX_FINDINGS:
                break

        self.logger.info(f"DOMXSS module finished: {findings} potential flow(s).")

    def _report(self, url: str, sink: str, source: str, snippet: str, line_no: int):
        self.context.add_vulnerability(
            name=f"Potential DOM XSS ({source} → {sink})",
            severity="Medium",
            description=f"Static analysis found source '{source}' and sink '{sink}' in a nearby code region. "
                        "This is a source-to-sink review candidate; proximity alone does not establish a "
                        "runtime data flow or JavaScript execution.",
            cwe="CWE-79",
            remediation="Use safe sinks (textContent / createTextNode), sanitize with DOMPurify before "
                        "insertion, and validate postMessage origins. Avoid eval/Function on any "
                        "request-derived string.",
            evidence={'url': url, 'line': line_no, 'source': source, 'sink': sink,
                      'snippet': snippet,
                      'finding_type': 'static_source_sink_proximity_candidate',
                      'candidate_only': True,
                      'runtime_dataflow_confirmed': False,
                      'script_execution_attempted': False},
            severity="Info",
            confidence=0.40
        )
