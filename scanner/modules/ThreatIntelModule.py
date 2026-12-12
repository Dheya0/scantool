# /scanner/modules/ThreatIntelModule.py

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Set, Optional, List
from urllib.parse import urlparse

import requests

from ..base_module import ScannerModule
from ..scan_context import ScanContext


class ThreatIntelModule(ScannerModule):
    """
    [V4 - The Comprehensive Edition]
    - دعم هيكلي لمزودي خدمات متعددين (OTX و VirusTotal).
    - إضافة Rate Limiting داخلي (Polite Delay) لتجنب حظر الـ API الاستباقي.
    - تحسين التعامل مع أخطاء الشبكة والـ 429.
    """
    PHASE = 5  # Post-scan Enrichment

    def __init__(self, context: ScanContext):
        super().__init__(context)

        self.otx_api_key = os.getenv('OTX_API_KEY')
        self.vt_api_key = os.getenv('VIRUSTOTAL_API_KEY')

        # [إصلاح النقص 5] إضافة تأخير بين الطلبات للواجهات الخارجية
        self.api_delay = 0.5  # نصف ثانية بين الطلبات (يمكن تغييره)

        self.base_url_otx = "https://otx.alienvault.com/api/v1"
        self.base_url_vt = "https://www.virustotal.com/api/v3"

        # Threat-intelligence providers are explicit external integrations with
        # fixed public host allowlists; they must not inherit arbitrary proxies.
        from ..network_policy import NetworkScopePolicy, PinnedScopeHTTPAdapter

        def provider_session(base_url, headers=None):
            policy = NetworkScopePolicy(
                target_url=base_url,
                allowed_hosts=[urlparse(base_url).hostname],
                allow_internal=False,
            )
            session = requests.Session()
            session.trust_env = False
            session.mount("http://", PinnedScopeHTTPAdapter(policy, max_retries=0))
            session.mount("https://", PinnedScopeHTTPAdapter(policy, max_retries=0))
            if headers:
                session.headers.update(headers)
            return session

        self.otx_session = provider_session(
            self.base_url_otx,
            {'X-OTX-API-KEY': self.otx_api_key} if self.otx_api_key else None
        )
        self.vt_session = provider_session(
            self.base_url_vt,
            {'x-apikey': self.vt_api_key} if self.vt_api_key else None
        )

        # إذا استخدمنا Delay، يجب تقليل الـ Workers لكي لا نكسر فكرة التأخير
        self.max_workers = 3
        self.cache_ttl = 86400 * 3

    def run(self):
        if not self.otx_api_key and not self.vt_api_key:
            self.logger.info("No Threat Intel API keys configured. Skipping module.")
            return {
                "module_status": "skipped",
                "reason_code": "threat_intel_credentials_missing",
                "reason": "Threat intelligence enrichment requires an operator-configured OTX_API_KEY or VIRUSTOTAL_API_KEY.",
            }

        self.logger.info("Starting Threat Intelligence enrichment...")

        # [فحص 2026-12 — C8] المصدر الصحيح: قائمة الثغرات الحية في المحرك عبر السياق
        # (كان يقرأ context['vulnerabilities'] غير الموجودة فتتخطى الوحدة دائماً).
        vulnerabilities = self.context.vulnerabilities
        unique_cves = {vuln.get('cve') for vuln in vulnerabilities if vuln.get('cve')}

        if not unique_cves:
            self.logger.info("No CVEs found in current results to enrich.")
            return {
                "module_status": "completed",
                "reason_code": "no_cve_indicators",
                "reason": "No CVE identifiers were present in the findings; no external enrichment request was necessary.",
            }

        threat_data_map = self._get_from_cache(unique_cves)
        cves_to_fetch = unique_cves - set(threat_data_map.keys())

        if cves_to_fetch:
            self.logger.info(f"Fetching live threat intel for {len(cves_to_fetch)} new CVE(s)...")
            new_intel_data = self._fetch_live_data(cves_to_fetch)

            for cve, data in new_intel_data.items():
                if data:
                    threat_data_map[cve] = data

            self._save_to_cache(new_intel_data)

        if threat_data_map:
            for vuln in vulnerabilities:
                cve_id = vuln.get('cve')
                if cve_id and cve_id in threat_data_map:
                    # القائمة هي نفس كائن results['vulnerabilities'] — التعديل ينعكس فوراً
                    vuln['threat_intelligence'] = threat_data_map[cve_id]

        self.logger.info("Threat Intelligence enrichment finished.")

    def _fetch_live_data(self, cves: Set[str]) -> Dict[str, List[dict]]:
        """يجلب البيانات من واجهات برمجة التطبيقات المختلفة بالتوازي."""
        results_map = {cve: [] for cve in cves}

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # [إصلاح النقص 1] دعم متعدد للمزودين
            future_to_cve_and_provider = {}
            for cve in cves:
                if self.otx_api_key:
                    f = executor.submit(self._query_single_otx, cve)
                    future_to_cve_and_provider[f] = (cve, 'OTX')
                if self.vt_api_key:
                    f = executor.submit(self._query_single_virustotal, cve)
                    future_to_cve_and_provider[f] = (cve, 'VT')

            for future in as_completed(future_to_cve_and_provider):
                cve, provider = future_to_cve_and_provider[future]
                try:
                    intel_info = future.result()
                    if intel_info:
                        results_map[cve].append(intel_info)
                except Exception as e:
                    self.logger.warning(f"Failed to fetch {provider} intel for {cve}: {e}")

        return {cve: data for cve, data in results_map.items() if data}

    def _query_single_otx(self, cve_id: str, retries: int = 2) -> Optional[dict]:
        url = f"{self.base_url_otx}/indicators/cve/{cve_id}/general"

        # [إصلاح النقص 5] تأخير استباقي لتجنب الـ Rate Limiting
        time.sleep(self.api_delay)

        # [إصلاح النقص 2] تحسين التعامل مع أخطاء الشبكة والـ 429
        for attempt in range(retries + 1):
            try:
                response = self.otx_session.get(url, timeout=10)

                if response.status_code == 404:
                    return None

                if response.status_code in [429, 500, 502, 503, 504]:
                    delay = (attempt + 1) * 3  # Backoff أقوى: 3s, 6s
                    self.logger.debug(f"OTX Error {response.status_code}. Sleeping for {delay}s...")
                    time.sleep(delay)
                    continue

                response.raise_for_status()
                data = response.json()

                pulse_count = data.get('pulse_info', {}).get('count', 0)
                return {
                    "provider": "AlienVault OTX",
                    "is_active": pulse_count > 0,
                    "summary": f"{pulse_count} related threat pulses.",
                    "reference_url": f"https://otx.alienvault.com/indicator/cve/{cve_id}"
                }

            except requests.RequestException as e:
                self.logger.debug(f"OTX network error for {cve_id} (Attempt {attempt + 1}): {e}")
                time.sleep(2)  # تأخير أطول لأخطاء الشبكة العامة (مثل Connection Timeout)

        return None

    def _query_single_virustotal(self, cve_id: str, retries: int = 2) -> Optional[dict]:
        """
        [إصلاح النقص 1] جاهز للتفعيل الفوري بمجرد توفر حساب VT
        VirusTotal API V3 للبحث عن الـ CVEs
        """
        # مسار البحث عن CVEs في VT V3
        url = f"{self.base_url_vt}/vulnerabilities/{cve_id}"

        time.sleep(self.api_delay)

        for attempt in range(retries + 1):
            try:
                response = self.vt_session.get(url, timeout=10)

                if response.status_code == 404:
                    return None

                if response.status_code == 429:
                    delay = (attempt + 1) * 3
                    self.logger.debug(f"VT Rate limit hit. Sleeping for {delay}s...")
                    time.sleep(delay)
                    continue

                response.raise_for_status()
                data = response.json().get('data', {})

                attributes = data.get('attributes', {})
                cvss_score = attributes.get('cvss_v3', {}).get('base_score', 'N/A')

                return {
                    "provider": "VirusTotal",
                    "is_active": True,  # إذا وجدناه في VT، فهذا يعني أنه معروف ومراقب
                    "summary": f"CVSS Score: {cvss_score}. Known vulnerability.",
                    "reference_url": f"https://www.virustotal.com/gui/vulnerability/{cve_id}"
                }

            except requests.RequestException as e:
                self.logger.debug(f"VT network error for {cve_id} (Attempt {attempt + 1}): {e}")
                time.sleep(2)

        return None

    # --- Cache Management ---
    def _get_from_cache(self, cves: Set[str]) -> Dict[str, List[dict]]:
        redis_client = self.context.get_redis_client()
        if not redis_client or not cves: return {}

        try:
            pipe = redis_client.pipeline()
            for cve in cves:
                pipe.get(f"threat_intel:{cve}")
            cached_results = pipe.execute()

            data_map = {}
            for cve, result in zip(cves, cached_results):
                if result:
                    data_map[cve] = json.loads(result)

            if data_map:
                self.logger.info(f"Loaded {len(data_map)} CVEs from cache.")
            return data_map
        except Exception as e:
            self.logger.error(f"Redis cache GET error for threat intel: {e}")
            return {}

    def _save_to_cache(self, data_map: Dict[str, List[dict]]):
        redis_client = self.context.get_redis_client()
        if not redis_client or not data_map: return

        try:
            pipe = redis_client.pipeline()
            for cve, data in data_map.items():
                pipe.set(f"threat_intel:{cve}", json.dumps(data), ex=self.cache_ttl)
            pipe.execute()
            self.logger.info(f"Cached threat intel for {len(data_map)} CVEs.")
        except Exception as e:
            self.logger.error(f"Redis cache SET error for threat intel: {e}")