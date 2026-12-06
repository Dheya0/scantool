"""Evidence-driven, passive technology fingerprinting across common web stacks.

Technology labels are observations, not proof of a server-side runtime. Each label
retains bounded, non-sensitive indicators and a confidence estimate derived from
independent signal classes. Response bodies, cookie values, and raw header values
are never persisted in the technology inventory.
"""
import re
import threading
from urllib.parse import urlparse

from ..base_module import ScannerModule


class FingerprintModule(ScannerModule):
    IS_PASSIVE = True

    MAX_BODY_CHARS = 200_000
    MAX_TECHNOLOGIES = 80
    MAX_SIGNALS_PER_TECHNOLOGY = 12
    MAX_TOTAL_SIGNALS = 600

    # (header, expression, technology, category, confidence, safe indicator label)
    HEADER_SIGNATURES = (
        ("server", r"\bnginx\b", "Nginx", "web_server", 0.88, "server header identifies nginx"),
        ("server", r"\bapache(?:/|\b)", "Apache HTTP Server", "web_server", 0.88, "server header identifies apache"),
        ("server", r"\bmicrosoft-iis\b|\biis/", "Microsoft IIS", "web_server", 0.90, "server header identifies IIS"),
        ("server", r"\blitespeed\b", "LiteSpeed", "web_server", 0.90, "server header identifies LiteSpeed"),
        ("server", r"\bcaddy\b", "Caddy", "web_server", 0.90, "server header identifies Caddy"),
        ("server", r"\bopenresty\b", "OpenResty", "web_server", 0.92, "server header identifies OpenResty"),
        ("server", r"\benvoy\b", "Envoy", "proxy", 0.86, "server header identifies Envoy"),
        ("server", r"\bvarnish\b", "Varnish", "cache_proxy", 0.90, "server header identifies Varnish"),
        ("server", r"\bgunicorn\b", "Gunicorn", "application_server", 0.94, "server header identifies Gunicorn"),
        ("server", r"\buvicorn\b", "Uvicorn", "application_server", 0.94, "server header identifies Uvicorn"),
        ("server", r"\bwerkzeug\b", "Werkzeug", "application_server", 0.94, "server header identifies Werkzeug"),
        ("server", r"\bkestrel\b", "Kestrel", "application_server", 0.94, "server header identifies Kestrel"),
        ("server", r"\btomcat\b|\bapache-coyote\b", "Apache Tomcat", "application_server", 0.92, "server header identifies Tomcat"),
        ("server", r"\bjetty\b", "Eclipse Jetty", "application_server", 0.92, "server header identifies Jetty"),
        ("server", r"\bphusion passenger\b|\bpassenger\b", "Phusion Passenger", "application_server", 0.88, "server header identifies Passenger"),
        ("server", r"\bpuma\b", "Puma", "application_server", 0.92, "server header identifies Puma"),
        ("server", r"\bcowboy\b", "Cowboy", "application_server", 0.90, "server header identifies Cowboy"),
        ("server", r"\bwebrick\b", "WEBrick", "application_server", 0.88, "server header identifies WEBrick"),
        ("server", r"\bfasthttp\b", "fasthttp", "application_server", 0.92, "server header identifies fasthttp"),
        ("server", r"\btraefik\b", "Traefik", "proxy", 0.90, "server header identifies Traefik"),
        ("server", r"\bhaproxy\b", "HAProxy", "proxy", 0.90, "server header identifies HAProxy"),

        ("x-powered-by", r"\bphp\b", "PHP", "language", 0.93, "X-Powered-By identifies PHP"),
        ("x-powered-by", r"\basp\.net\b", "ASP.NET", "framework", 0.94, "X-Powered-By identifies ASP.NET"),
        ("x-powered-by", r"\bexpress\b", "Express.js", "framework", 0.94, "X-Powered-By identifies Express"),
        ("x-powered-by", r"\bnext\.?js\b", "Next.js", "framework", 0.94, "X-Powered-By identifies Next.js"),
        ("x-powered-by", r"\bnuxt\b", "Nuxt", "framework", 0.92, "X-Powered-By identifies Nuxt"),
        ("x-powered-by", r"\bjsp\b|\bservlet\b", "Java Servlet", "framework", 0.88, "X-Powered-By identifies Java Servlet"),
        ("x-powered-by", r"\bphusion passenger\b", "Phusion Passenger", "application_server", 0.90, "X-Powered-By identifies Passenger"),
        ("x-powered-by", r"\basp\.net core\b", "ASP.NET Core", "framework", 0.95, "X-Powered-By identifies ASP.NET Core"),
        ("x-powered-by", r"\bfastify\b", "Fastify", "framework", 0.93, "X-Powered-By identifies Fastify"),
        ("x-powered-by", r"\bnestjs?\b", "NestJS", "framework", 0.93, "X-Powered-By identifies NestJS"),
        ("x-powered-by", r"\bsails\.js\b", "Sails.js", "framework", 0.92, "X-Powered-By identifies Sails"),

        ("x-generator", r"\bwordpress\b", "WordPress", "cms", 0.94, "X-Generator identifies WordPress"),
        ("x-generator", r"\bdrupal\b", "Drupal", "cms", 0.94, "X-Generator identifies Drupal"),
        ("x-generator", r"\bjoomla\b", "Joomla", "cms", 0.94, "X-Generator identifies Joomla"),
        ("x-generator", r"\bmagento\b", "Magento", "cms", 0.94, "X-Generator identifies Magento"),
        ("cf-ray", r".+", "Cloudflare", "edge_platform", 0.98, "Cloudflare request identifier present"),
        ("x-amz-cf-id", r".+", "Amazon CloudFront", "edge_platform", 0.98, "CloudFront request identifier present"),
        ("x-vercel-id", r".+", "Vercel", "edge_platform", 0.96, "Vercel request identifier present"),
        ("x-nf-request-id", r".+", "Netlify", "edge_platform", 0.96, "Netlify request identifier present"),
        ("x-served-by", r"\bcache-[a-z0-9-]+\.fastly\.net\b", "Fastly", "edge_platform", 0.94, "Fastly cache identifier present"),

        ("x-aspnet-version", r".+", "ASP.NET", "framework", 0.96, "ASP.NET version header present"),
        ("x-aspnetmvc-version", r".+", "ASP.NET MVC", "framework", 0.96, "ASP.NET MVC version header present"),
        ("x-drupal-cache", r".+", "Drupal", "cms", 0.90, "Drupal cache header present"),
    )

    # (cookie-name expression, technology, category, confidence, safe label)
    COOKIE_SIGNATURES = (
        (r"^phpsessid$", "PHP", "language", 0.96, "PHP session cookie name"),
        (r"^laravel_session$", "Laravel", "framework", 0.98, "Laravel session cookie name"),
        (r"^csrftoken$", "Django", "framework", 0.92, "Django CSRF cookie name"),
        (r"^django_language$", "Django", "framework", 0.90, "Django language cookie name"),
        (r"^jsessionid$", "Java Servlet", "framework", 0.95, "Java session cookie name"),
        (r"^asp\.net_sessionid$", "ASP.NET", "framework", 0.97, "ASP.NET session cookie name"),
        (r"^connect\.sid$", "Express.js", "framework", 0.95, "Express session cookie name"),
        (r"^_rails_session$", "Ruby on Rails", "framework", 0.96, "Rails session cookie name"),
        (r"^ci_session$", "CodeIgniter", "framework", 0.94, "CodeIgniter session cookie name"),
        (r"^wordpress_", "WordPress", "cms", 0.92, "WordPress cookie name"),
        (r"^joomla_", "Joomla", "cms", 0.92, "Joomla cookie name"),
        (r"^mage-", "Magento", "cms", 0.92, "Magento cookie name"),
    )

    # (expression, technology, category, confidence, safe indicator label)
    BODY_SIGNATURES = (
        (r"/wp-content/|/wp-includes/|\bwp-json\b", "WordPress", "cms", 0.93, "WordPress asset or API marker"),
        (r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']wordpress", "WordPress", "cms", 0.96, "WordPress generator metadata"),
        (r"drupalSettings|/sites/default/files/|/misc/drupal\.js", "Drupal", "cms", 0.94, "Drupal runtime or asset marker"),
        (r"joomla!|/media/system/js/|com_content", "Joomla", "cms", 0.90, "Joomla runtime or asset marker"),
        (r"mage/cookies|mage-cache|Magento_Ui|/static/frontend/", "Magento", "cms", 0.91, "Magento runtime or asset marker"),

        (r"csrfmiddlewaretoken|django\.contrib\.admin|/static/admin/(?:css|js)/", "Django", "framework", 0.94, "Django form or admin marker"),
        (r"werkzeug debugger|werkzeug.exceptions", "Werkzeug", "application_server", 0.96, "Werkzeug runtime error marker"),
        (r"laravel_session|laravel\s+framework|/vendor/laravel/", "Laravel", "framework", 0.94, "Laravel runtime marker"),
        (r"symfony\\|/bundles/|_wdt/", "Symfony", "framework", 0.91, "Symfony runtime or profiler marker"),
        (r"whitelabel error page|org\.springframework|springframework\.web", "Spring Framework", "framework", 0.93, "Spring error or runtime marker"),
        (r"__viewstate|__eventvalidation|__dopostback|asp\.net", "ASP.NET Web Forms", "framework", 0.94, "ASP.NET Web Forms marker"),
        (r"rails-ujs|data-turbo(?:-track|-method)?|authenticity_token", "Ruby on Rails", "framework", 0.92, "Rails form or Turbo marker"),
        (r"phoenix\.live_view|phx-(?:click|submit|change|connected)", "Phoenix LiveView", "framework", 0.95, "Phoenix LiveView marker"),
        (r"actix-web|rocket::|<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']rocket", "Rust web stack", "framework", 0.90, "Rust web framework marker"),



        (r"net/http: panic serving|gorilla/mux|github\.com/gofiber/fiber|gin-gonic/gin", "Go web stack", "framework", 0.92, "Go HTTP framework or runtime marker"),
        (r"io\.ktor\.server|ktor-server-", "Ktor", "framework", 0.93, "Ktor server runtime marker"),
        (r"playframework|play\.api\.mvc", "Play Framework", "framework", 0.91, "Play Framework runtime marker"),
        (r"quarkus|io\.quarkus", "Quarkus", "framework", 0.92, "Quarkus runtime marker"),
        (r"io\.micronaut|micronaut-", "Micronaut", "framework", 0.92, "Micronaut runtime marker"),
        (r"fastify|nestjs|@nestjs/", "Node.js framework", "framework", 0.88, "Node.js framework marker"),
        (r"fastapi", "FastAPI", "framework", 0.86, "FastAPI runtime marker"),

        (r"__next_data__|/_next/static/|next-router-prefetch", "Next.js", "framework", 0.95, "Next.js page or asset marker"),
        (r"/_nuxt/|__nuxt__|data-nuxt", "Nuxt", "framework", 0.95, "Nuxt page or asset marker"),
        (r"ng-version=|\bng-app(?:=|\s)", "Angular", "frontend_framework", 0.95, "Angular runtime marker"),
        (r"data-reactroot|__react_devtools_global_hook__|react-dom(?:\.production)?\.min\.js", "React", "frontend_framework", 0.91, "React runtime marker"),
        (r"data-v-[0-9a-f]{5,}|__vue__|vue\.runtime", "Vue.js", "frontend_framework", 0.93, "Vue runtime marker"),
        (r"data-sveltekit|svelte-h|__sveltekit", "Svelte / SvelteKit", "frontend_framework", 0.94, "Svelte runtime marker"),
        (r"<astro-island\b|astro:assets|astro-slot", "Astro", "frontend_framework", 0.96, "Astro island marker"),
        (r"ember-view|ember-cli", "Ember.js", "frontend_framework", 0.92, "Ember runtime marker"),
        (r"alpine\.js|x-data=[\"']", "Alpine.js", "frontend_framework", 0.88, "Alpine.js directive marker"),
        (r"jquery(?:[-.]\d|\.min\.js)", "jQuery", "javascript_library", 0.88, "jQuery asset marker"),
        (r"vite/modulepreload-polyfill|/@vite/client|__vite__mapdeps", "Vite", "build_tool", 0.91, "Vite development/runtime marker"),
    )

    ASSET_SIGNATURES = (
        (r"/_next/", "Next.js", "framework", 0.92, "Next.js asset path"),
        (r"/_nuxt/", "Nuxt", "framework", 0.92, "Nuxt asset path"),
        (r"/wp-content/|/wp-includes/", "WordPress", "cms", 0.90, "WordPress asset path"),
        (r"/sites/(?:default|all)/", "Drupal", "cms", 0.88, "Drupal asset path"),
        (r"/static/frontend/", "Magento", "cms", 0.82, "Magento frontend asset path"),
        (r"/(?:build|assets)/.*\.svelte\.", "Svelte / SvelteKit", "frontend_framework", 0.82, "Svelte asset path"),
    )

    ROUTE_SIGNATURES = (
        (r"\.php(?:$|/)", "PHP", "language", 0.68, "PHP route extension"),
        (r"\.(?:aspx|ashx|asmx|axd)(?:$|/)", "ASP.NET", "framework", 0.72, "ASP.NET route extension"),
        (r"\.(?:jsp|jspx)(?:$|/)", "Java Servlet", "framework", 0.72, "JSP route extension"),
        (r"\.rb(?:$|/)", "Ruby", "language", 0.62, "Ruby route extension"),
        (r"\.py(?:$|/)", "Python", "language", 0.62, "Python route extension"),
    )

    RUNTIME_RELATIONSHIPS = {
        "Laravel": ("PHP", "language", 0.80, "Laravel ecosystem implies PHP runtime"),
        "Django": ("Python", "language", 0.80, "Django ecosystem implies Python runtime"),
        "FastAPI": ("Python", "language", 0.84, "FastAPI framework identifies the Python ecosystem"),
        "Werkzeug": ("Python", "language", 0.82, "Werkzeug is a Python WSGI toolkit"),
        "Gunicorn": ("Python", "language", 0.80, "Gunicorn commonly serves Python WSGI applications"),
        "Uvicorn": ("Python", "language", 0.85, "Uvicorn is a Python ASGI server"),
        "Express.js": ("Node.js", "runtime", 0.82, "Express framework runs on the Node.js ecosystem"),
        "Next.js": ("Node.js", "runtime", 0.82, "Next.js is built on the Node.js ecosystem"),
        "Nuxt": ("Node.js", "runtime", 0.78, "Nuxt commonly uses the Node.js ecosystem"),
        "Spring Framework": ("Java", "language", 0.82, "Spring framework runs on the Java ecosystem"),
        "Java Servlet": ("Java", "language", 0.88, "Servlet API identifies the Java runtime ecosystem"),
        "ASP.NET": (".NET", "runtime", 0.84, "ASP.NET identifies the .NET ecosystem"),
        "ASP.NET MVC": (".NET", "runtime", 0.84, "ASP.NET MVC identifies the .NET ecosystem"),
        "ASP.NET Web Forms": (".NET", "runtime", 0.84, "ASP.NET Web Forms identifies the .NET ecosystem"),
        "Ruby on Rails": ("Ruby", "language", 0.84, "Rails framework implies Ruby runtime"),
        "Phusion Passenger": ("Ruby", "language", 0.74, "Passenger commonly serves Ruby applications"),
        "Puma": ("Ruby", "language", 0.82, "Puma is a Ruby application server"),
        "Phoenix LiveView": ("Elixir", "language", 0.84, "Phoenix framework implies Elixir runtime"),
        "Rust web stack": ("Rust", "language", 0.84, "Rust web framework marker"),
        "Symfony": ("PHP", "language", 0.78, "Symfony framework implies PHP runtime"),
        "Apache Tomcat": ("Java", "language", 0.78, "Tomcat application server runs Java applications"),
        "Eclipse Jetty": ("Java", "language", 0.78, "Jetty application server runs Java applications"),
        "Kestrel": (".NET", "runtime", 0.86, "Kestrel is the ASP.NET Core web server"),
        "fasthttp": ("Go", "language", 0.86, "fasthttp is a Go HTTP implementation"),
        "Fastify": ("Node.js", "runtime", 0.82, "Fastify runs on the Node.js ecosystem"),
        "NestJS": ("Node.js", "runtime", 0.82, "NestJS runs on the Node.js ecosystem"),
        "Sails.js": ("Node.js", "runtime", 0.82, "Sails.js runs on the Node.js ecosystem"),
        "Go web stack": ("Go", "language", 0.86, "Go web framework marker"),
        "Ktor": ("Kotlin", "language", 0.84, "Ktor framework commonly runs on Kotlin/JVM"),
        "Play Framework": ("Scala", "language", 0.78, "Play Framework is commonly used with Scala or Java"),
        "Quarkus": ("Java", "language", 0.82, "Quarkus JVM runtime marker"),
        "Micronaut": ("Java", "language", 0.80, "Micronaut JVM ecosystem marker"),
    }

    PROTOCOL_CONTENT_TYPES = (
        ("application/grpc", "gRPC", "protocol", 0.98, "gRPC content type"),
        ("application/grpc-web", "gRPC-Web", "protocol", 0.98, "gRPC-Web content type"),
        ("text/event-stream", "Server-Sent Events", "protocol", 0.98, "SSE response content type"),
        ("application/soap+xml", "SOAP", "protocol", 0.98, "SOAP response content type"),
        ("application/graphql-response+json", "GraphQL", "protocol", 0.96, "GraphQL response content type"),
        ("application/graphql", "GraphQL", "protocol", 0.96, "GraphQL content type"),
        ("application/json-rpc", "JSON-RPC", "protocol", 0.96, "JSON-RPC content type"),
        ("application/cbor", "CBOR", "serialization", 0.97, "CBOR content type"),
        ("application/msgpack", "MessagePack", "serialization", 0.97, "MessagePack content type"),
        ("application/x-protobuf", "Protocol Buffers", "serialization", 0.96, "Protocol Buffers content type"),
    )

    PROTOCOL_BODY_SIGNATURES = (
        (r"<(?:soap:)?envelope\b", "SOAP", "protocol", 0.96, "SOAP envelope marker"),
        (r"<(?:methodCall|methodResponse)\b", "XML-RPC", "protocol", 0.96, "XML-RPC request/response marker"),
        (r'"jsonrpc"\s*:\s*"2\.0"', "JSON-RPC", "protocol", 0.96, "JSON-RPC 2.0 message marker"),
    )

    def __init__(self, context):
        super().__init__(context)
        self._data_lock = threading.Lock()
        self.checked_headers_for_version = False

    @staticmethod
    def _headers(response):
        result = {}
        headers = getattr(response, "headers", {}) or {}
        try:
            for key, value in headers.items():
                result[str(key).lower()] = str(value)
        except (AttributeError, TypeError):
            pass
        return result

    @staticmethod
    def _cookie_names(response, headers):
        names = set()
        cookies = getattr(response, "cookies", None)
        if cookies is not None:
            try:
                for cookie in cookies:
                    name = getattr(cookie, "name", None)
                    if name:
                        names.add(str(name).lower())
            except (TypeError, AttributeError):
                pass

        # Parse only cookie names. Values and attributes are intentionally discarded.
        set_cookie = headers.get("set-cookie", "")
        for part in re.split(r",(?=\s*[^;,=\s]+\s*=)", set_cookie):
            match = re.match(r"\s*([^;=\s]+)\s*=", part)
            if match:
                names.add(match.group(1).lower())
        return names

    @staticmethod
    def _safe_path(response):
        raw_url = str(getattr(response, "url", "") or "")
        try:
            path = urlparse(raw_url).path or "/"
        except ValueError:
            path = "/"
        return path[:240]

    def _collect_signals(self, response):
        headers = self._headers(response)
        path = self._safe_path(response)
        signals = []

        def add(name, category, source, indicator, confidence):
            signals.append({
                "name": name,
                "category": category,
                "source": source,
                "indicator": indicator,
                "confidence": float(confidence),
                "path": path,
            })

        for header, expression, name, category, confidence, indicator in self.HEADER_SIGNATURES:
            value = headers.get(header, "")
            if value and re.search(expression, value, re.I):
                add(name, category, f"header:{header}", indicator, confidence)

        for cookie_name in self._cookie_names(response, headers):
            for expression, name, category, confidence, indicator in self.COOKIE_SIGNATURES:
                if re.search(expression, cookie_name, re.I):
                    add(name, category, "cookie_name", indicator, confidence)

        content_type = headers.get("content-type", "").lower()
        is_text = (
            any(token in content_type for token in (
                "text/", "json", "javascript", "xml", "yaml", "graphql"
            ))
            or not content_type
        )
        if is_text:
            try:
                body = str(getattr(response, "text", "") or "")[:self.MAX_BODY_CHARS]
            except (UnicodeError, ValueError, AttributeError):
                body = ""
            if body:
                for expression, name, category, confidence, indicator in self.PROTOCOL_BODY_SIGNATURES:
                    if re.search(expression, body, re.I):
                        add(name, category, "protocol_body_marker", indicator, confidence)

                for expression, name, category, confidence, indicator in self.BODY_SIGNATURES:
                    if re.search(expression, body, re.I):
                        add(name, category, "body_marker", indicator, confidence)

                for expression, name, category, confidence, indicator in self.ASSET_SIGNATURES:
                    if re.search(expression, body, re.I):
                        add(name, category, "asset_reference", indicator, confidence)

        for expression, name, category, confidence, indicator in self.ROUTE_SIGNATURES:
            if re.search(expression, path, re.I):
                add(name, category, "route_extension", indicator, confidence)

        # Streaming and typed API protocols are independent of backend language.
        for media_type, name, category, confidence, indicator in self.PROTOCOL_CONTENT_TYPES:
            if media_type in content_type:
                add(name, category, "response_content_type", indicator, confidence)

        request = getattr(response, "request", None)
        request_headers = getattr(request, "headers", {}) or {}
        request_content_type = ""
        try:
            request_content_type = str(
                next((value for key, value in request_headers.items()
                      if str(key).lower() == "content-type"), "")
            ).lower()
        except (AttributeError, TypeError):
            pass
        for media_type, name, category, confidence, indicator in self.PROTOCOL_CONTENT_TYPES:
            if media_type in request_content_type:
                add(name, category, "request_content_type", indicator, confidence)

        if re.search(r"/(?:api/)?graphql(?:/|$)", path, re.I):
            add("GraphQL", "protocol", "endpoint_path", "GraphQL endpoint route", 0.86)

        if headers.get("upgrade", "").lower() == "websocket":
            add("WebSocket", "protocol", "upgrade_header", "HTTP Upgrade: websocket", 0.99)
        if str(getattr(response, "status_code", "")) == "101":
            add("WebSocket", "protocol", "handshake_status", "HTTP 101 protocol switch", 0.98)

        return signals, headers

    @staticmethod
    def _confidence(signals):
        # Repeated responses from the same evidence class must not inflate confidence.
        best_by_source = {}
        for signal in signals:
            key = signal["source"].split(":", 1)[0]
            best_by_source[key] = max(best_by_source.get(key, 0.0), signal["confidence"])
        probability = 1.0
        for value in best_by_source.values():
            probability *= (1.0 - value)
        return round(min(0.99, 1.0 - probability), 2)

    def _persist_signals(self, signals):
        if not signals:
            return
        with self._data_lock:
            inventory = self.context.get_shared_data("technology_inventory", {})
            if not isinstance(inventory, dict):
                inventory = {}
            technologies = inventory.get("technologies", {})
            if not isinstance(technologies, dict):
                technologies = {}

            accepted = sum(
                len(entry.get("signals", []))
                for entry in technologies.values()
                if isinstance(entry, dict)
            )
            for signal in signals:
                name = signal["name"]
                entry = technologies.get(name)
                if entry is None:
                    # Do not create empty technology entries after the evidence budget
                    # is exhausted; an inventory item must always have supporting data.
                    if len(technologies) >= self.MAX_TECHNOLOGIES or accepted >= self.MAX_TOTAL_SIGNALS:
                        continue
                    entry = {
                        "name": name,
                        "category": signal["category"],
                        "confidence": signal["confidence"],
                        "signals": [],
                    }
                    technologies[name] = entry
                if entry.get("category") != signal["category"]:
                    continue
                identity = (signal["source"], signal["indicator"], signal["path"])
                existing = {
                    (item.get("source"), item.get("indicator"), item.get("path"))
                    for item in entry.get("signals", [])
                    if isinstance(item, dict)
                }
                if identity in existing or len(entry["signals"]) >= self.MAX_SIGNALS_PER_TECHNOLOGY:
                    continue
                if accepted >= self.MAX_TOTAL_SIGNALS:
                    continue
                entry["signals"].append({
                    "source": signal["source"],
                    "indicator": signal["indicator"],
                    "path": signal["path"],
                    "confidence": signal["confidence"],
                })
                entry["confidence"] = self._confidence(entry["signals"])
                accepted += 1

            ordered = sorted(
                technologies.values(),
                key=lambda item: (-float(item.get("confidence", 0.0)), item.get("name", "")),
            )
            by_category = {}
            for entry in ordered:
                by_category.setdefault(entry["category"], []).append(entry["name"])

            inventory = {
                "version": 2,
                "technologies": technologies,
                "by_category": by_category,
                "technology_count": len(technologies),
                "signal_count": sum(len(item.get("signals", [])) for item in technologies.values()),
            }
            self.context.set_shared_data("technology_inventory", inventory)

            # Backward-compatible, category-level summary for existing consumers.
            legacy = self.context.get_shared_data("technologies", {})
            if not isinstance(legacy, dict):
                legacy = {}
            for category, names in by_category.items():
                if names:
                    legacy[category] = names[0]
            self.context.set_shared_data("technologies", legacy)

    def analyze_response(self, response):
        """Observe every HTTP response; persist only technology labels and safe indicators."""
        if response is None:
            return
        signals, headers = self._collect_signals(response)
        derived = []
        observed_names = {signal["name"] for signal in signals}
        for signal in signals:
            relationship = self.RUNTIME_RELATIONSHIPS.get(signal["name"])
            if relationship:
                name, category, confidence, indicator = relationship
                if name not in observed_names:
                    derived.append({
                        "name": name,
                        "category": category,
                        "source": "framework_ecosystem",
                        "indicator": indicator,
                        "confidence": confidence,
                        "path": signal["path"],
                    })
                    observed_names.add(name)
        self._persist_signals(signals + derived)

        # Preserve the existing low-severity server version disclosure observation.
        server = headers.get("server", "")
        if (
            server and re.search(r"\d", server)
            and not self.checked_headers_for_version
        ):
            with self._data_lock:
                if not self.checked_headers_for_version:
                    self.context.add_vulnerability(
                        name="Server Version Information Leak",
                        severity="Low",
                        description="The HTTP Server header discloses a software version.",
                        cwe="CWE-200",
                        remediation="Configure the server or reverse proxy to suppress unnecessary version details.",
                        evidence={"header_name": "Server", "version_disclosed": True},
                    )
                    self.checked_headers_for_version = True
