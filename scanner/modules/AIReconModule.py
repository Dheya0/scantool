# /scanner/modules/AIReconModule.py
import json
import logging
import os
from urllib.parse import urlparse
import io

# [V8] تبعية الذكاء الاصطناعي اختيارية الآن: غياب google-generativeai يعطّل
# الوحدة بأمانة (تُسجَّل ولا تنفذ) بدل انهيار استيرادها وموت باقي الوحدات.
try:
    import google.generativeai as genai
    GENAI_AVAILABLE = True
except ImportError:
    genai = None
    GENAI_AVAILABLE = False

from bs4 import BeautifulSoup
from PIL import Image

from ..base_module import ScannerModule, got_response


class AIReconModule(ScannerModule):
    """
    Uses the Gemini model to perform a preliminary analysis of a webpage
    and optionally generate targeted payloads.

    [فحص 2026-12 — نتيجة C6] الوحدة كانت منهارة دائماً: تستخدم self.core غير الموجود،
    وPHASE=0 خارج مراحل المحرك (1..5) فلن تُجدول أصلاً. أُصلح الاثنان.
    """
    PHASE = 1  # مرحلة الاستطلاع (كانت 0 — خارج مراحل المحرك فلا تُجدول أبداً)

    def __init__(self, scanner_core):
        super().__init__(scanner_core)
        self.api_key = os.getenv('GEMINI_API_KEY')
        self.logger = logging.getLogger(__name__)

    def run(self):
        """Main logic for the AI reconnaissance scan."""
        if not self.api_key or not GENAI_AVAILABLE:
            if not GENAI_AVAILABLE:
                self.logger.info("AI Recon: google-generativeai not installed. Skipping (optional dependency).")
            else:
                self.logger.error("GEMINI_API_KEY is not configured. Skipping AI Recon.")
            return {
                "module_status": "skipped",
                "reason_code": "optional_ai_service_unavailable",
                "reason": "AI Recon requires the optional Gemini dependency and an operator-provided API key.",
            }

        genai.configure(api_key=self.api_key)

        self.logger.info(f"AI Recon: Fetching content for {self.context.target_url}")
        response = self.context.make_request('get', self.context.target_url)
        if not got_response(response) or not response.text:
            return {
                "module_status": "partial",
                "reason_code": "target_content_unavailable",
                "reason": "AI Recon could not obtain readable target content.",
            }

        soup = BeautifulSoup(response.text, 'html.parser')
        page_text = ' '.join(soup.stripped_strings)[:15000]

        screenshot = self._take_screenshot()

        try:
            self.logger.info("AI Recon: Sending reconnaissance request to Gemini API...")
            model = genai.GenerativeModel('gemini-1.5-flash-latest')
            prompt = self._create_recon_prompt()

            input_content = [prompt, "--- WEBPAGE TEXT CONTENT ---", page_text]
            if screenshot:
                input_content.insert(1, screenshot)
                input_content.insert(1, "--- WEBPAGE SCREENSHOT ---")

            api_response = model.generate_content(input_content, request_options={'timeout': 60})
            analysis = self._parse_json_response(api_response.text)
            if isinstance(analysis, dict) and analysis.get("error"):
                return {
                    "module_status": "partial",
                    "reason_code": "invalid_ai_analysis",
                    "reason": "The AI provider returned an unreadable analysis; no AI-derived guidance was applied.",
                }
            return {
                "module_status": "completed",
                "analysis": analysis,
            }

        except Exception as e:
            self.logger.error(f"AI Recon: Error communicating with Gemini API: {e}", exc_info=True)
            return {
                "module_status": "partial",
                "reason_code": "ai_provider_error",
                "reason": f"AI provider request failed ({type(e).__name__}); other scanner modules remain independent.",
            }

    def _take_screenshot(self) -> Image.Image | None:
        driver = self.context.selenium_driver
        if driver:
            try:
                self.logger.info("AI Recon: Taking screenshot with Selenium...")
                parsed = urlparse(self.context.target_url)
                self.context.resolve_outbound_endpoint(
                    parsed.hostname or "",
                    parsed.port or (443 if parsed.scheme == "https" else 80),
                    parsed.scheme,
                    "http",
                )
                if not self.context.consume_network_operation("browser_navigation"):
                    return None
                driver.set_page_load_timeout(
                    max(0.05, min(30.0, self.context.remaining_scan_seconds))
                )
                driver.get(self.context.target_url)
                return Image.open(io.BytesIO(driver.get_screenshot_as_png()))
            except Exception as e:
                self.logger.warning(f"AI Recon: Failed to take screenshot: {e}")
        return None

    def _parse_json_response(self, text: str) -> dict | list:
        """Safely cleans and parses a JSON string from the model's response."""
        try:
            # Find the first '{' or '[' and the last '}' or ']'
            start = text.find('{')
            end = text.rfind('}')
            if start == -1 or end == -1:
                start = text.find('[')
                end = text.rfind(']')

            if start != -1 and end != -1:
                text = text[start: end + 1]
            return json.loads(text)
        except json.JSONDecodeError as e:
            self.logger.error(f"Failed to parse JSON response from AI: {e}")
            self.logger.debug(f"Raw AI response was: {text}")
            return {"error": "Failed to parse JSON response from AI."}

    def _create_recon_prompt(self):
        """Creates the prompt for the reconnaissance task."""
        # [CRITICAL FIX] Removed 'f' from the f-string.
        return """
        You are an advanced web security analyst. Given webpage content, generate a comprehensive preliminary reconnaissance report.

        Output Rules:
        - Respond ONLY with a valid JSON object. Do not include markdown or explanations.

        JSON Structure:
        {
          "page_type": "string",
          "main_functions": ["string"],
          "potential_tech": ["string"],
          "recommended_modules": ["string"],
          "summary_ar": "string"
        }

        Instructions:
        1. "page_type": Classify the page (e.g., "Login Form", "E-commerce Product Page").
        2. "main_functions": List all key user-facing features (e.g., "User Authentication").
        3. "potential_tech": Infer technologies (e.g., "React", "SQL").
        4. "recommended_modules": Suggest modules from this list: [SQLInjectionModuleV5, XSSModuleV5, LFIModule, BusinessLogicModule, AccessControlModule].
        5. "summary_ar": Provide a concise 2-sentence summary in Arabic.
        """

    def generate_custom_payloads(self, recon_analysis: dict) -> dict:
        """Generates custom payloads based on the reconnaissance analysis."""
        if not self.api_key: return {}

        type_map = {'SQLInjectionModuleV5': 'sqli', 'XSSModuleV5': 'xss', 'LFIModule': 'lfi'}
        vuln_types = {type_map[m] for m in recon_analysis.get('recommended_modules', []) if m in type_map}
        if not vuln_types: return {}

        self.logger.info(f"AI Recon: Generating custom payloads for {vuln_types}...")
        try:
            model = genai.GenerativeModel('gemini-1.5-flash-latest')
            analysis_str = json.dumps(recon_analysis, ensure_ascii=False)

            prompt = self._create_payload_prompt(analysis_str, list(vuln_types))

            response = model.generate_content(prompt, request_options={'timeout': 90})
            generated_payloads = self._parse_json_response(response.text)

            self.logger.info(f"AI generated {sum(len(v) for v in generated_payloads.values())} custom payloads.")
            return generated_payloads if isinstance(generated_payloads, dict) else {}
        except Exception as e:
            self.logger.error(f"AI Payload generation failed: {e}", exc_info=True)
            return {}

    def _create_payload_prompt(self, analysis_str: str, vuln_types: list) -> str:
        """Creates the prompt for the payload generation task."""
        # [CRITICAL FIX] Removed 'f' from the f-string.
        return """
        You are a web exploitation payload generator. Based on the provided webpage analysis and a list of vulnerability types,
        generate a JSON object of targeted, high-quality payloads.

        Webpage Analysis: {analysis}
        Vulnerability Types to Target: {vuln_types}

        Output Rules:
        - Respond ONLY with a valid JSON object.
        - Keys should be the vulnerability types from the list provided.
        - Values should be an array of payload objects.
        - Each payload object MUST have "name", "type", and "value".

        JSON Structure Example:
        {{
          "sqli": [{{"name": "...", "type": "sqli", "value": "..."}}],
          "xss": [{{"name": "...", "type": "xss", "value": "..."}}]
        }}

        Guidelines:
        - Include 5-7 payloads per type.
        - Payloads should be realistic and ready-to-use.
        - Adapt payloads based on the analysis to maximize effectiveness.
        """.format(analysis=analysis_str, vuln_types=vuln_types)