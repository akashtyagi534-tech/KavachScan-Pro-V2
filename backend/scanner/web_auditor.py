import ipaddress
import re
import socket
import ssl
from urllib.parse import urljoin, urlparse
import httpx
from scanner.secrets_engine import scan_text_for_secrets

SENSITIVE_PATHS = [
    ("/.env", "Critical", "Exposed .env Environment File", "पब्लिक .env फ़ाइल खुली मिली"),
    ("/.git/config", "Critical", "Exposed Git Repository Config", "Git रिपॉज़िटरी कॉन्फ़िग फ़ाइल खुली मिली"),
    ("/dump.sql", "Critical", "Public SQL Database Dump Exposed", "वेबसाइट का SQL डेटाबेस डंप (/dump.sql) पब्लिक है"),
    ("/backup.zip", "Critical", "Public Website Backup Archive", "वेबसाइट का backup.zip पब्लिक है"),
    ("/wp-config.php.bak", "Critical", "WordPress Config Backup Exposed", "WordPress कॉन्फ़िग बैकअप फ़ाइल खुली है"),
    ("/actuator/env", "Critical", "Spring Boot /actuator/env Secrets Exposed", "Spring Boot /actuator/env कॉन्फ़िग पब्लिक है"),
    ("/server-status", "High", "Apache /server-status Diagnostics Exposed", "Apache /server-status लाइव ट्रैफ़िक पब्लिक है"),
    ("/phpinfo.php", "High", "Exposed phpinfo() Diagnostics", "सर्वर की phpinfo फ़ाइल पब्लिक है"),
    ("/swagger.json", "Medium", "Public Swagger API Docs Exposed", "Swagger API डॉक्यूमेंटेशन पब्लिक है"),
    ("/docs", "Medium", "Public API Docs Endpoint (/docs)", "पब्लिक API /docs एंडपॉइंट खुला है"),
    ("/firebase.json", "Medium", "Public Firebase Config Exposed", "firebase.json कॉन्फ़िग फ़ाइल पब्लिक है"),
]


def _matches_sensitive_signature(path: str, resp: httpx.Response) -> bool:
    """Confirm sensitive path response contains genuine file markers (zero SPA 200 false positives)."""
    txt = resp.text[:4000]
    low = txt.lower()
    is_html = "<html" in low[:350] or "<!doctype html" in low[:350]
    if path == "/.env":
        return not is_html and bool(re.search(r"^[A-Z0-9_]{2,24}\s*=", txt, re.M))
    if path == "/.git/config":
        return not is_html and ("[core]" in txt or "[remote " in txt)
    if path == "/dump.sql":
        return not is_html and any(k in txt.upper() for k in ("CREATE TABLE", "INSERT INTO", "MYSQL DUMP", "POSTGRESQL DATABASE DUMP"))
    if path == "/backup.zip":
        return resp.content[:4].startswith(b"PK") or "application/zip" in resp.headers.get("content-type", "").lower()
    if path == "/wp-config.php.bak":
        return "DB_NAME" in txt or "DB_PASSWORD" in txt or "<?php" in txt
    if path == "/actuator/env":
        return not is_html and ("propertySources" in txt or "activeProfiles" in txt)
    if path == "/server-status":
        return "apache server status" in low or "total accesses:" in low or "current time:" in low
    if path == "/phpinfo.php":
        return "php version" in low or "phpinfo()" in low
    if path == "/swagger.json":
        return not is_html and ('"openapi"' in txt or '"swagger"' in txt) and '"paths"' in txt
    if path == "/docs":
        return any(k in low for k in ("swagger-ui", "redoc", "openapi.json"))
    if path == "/firebase.json":
        return not is_html and any(k in txt for k in ('"hosting"', '"firestore"', '"database"', '"functions"'))
    return not is_html

REQUIRED_HEADERS = {
    "strict-transport-security": (
        "HSTS Header Missing",
        "HSTS सिक्योरिटी हेडर गायब है",
        'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
    ),
    "content-security-policy": (
        "Content-Security-Policy (CSP) Missing",
        "CSP (XSS सुरक्षा) हेडर गायब है",
        "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self';",
    ),
    "x-frame-options": (
        "X-Frame-Options Missing (Clickjacking Risk)",
        "X-Frame-Options (क्लिकजैकिंग सुरक्षा) हेडर गायब है",
        "X-Frame-Options: SAMEORIGIN",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options Missing",
        "X-Content-Type-Options हेडर गायब है",
        "X-Content-Type-Options: nosniff",
    ),
}


def normalize_url(target_url: str) -> str:
    url = target_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def is_public_target(target_url: str) -> tuple[bool, str, str]:
    """Validate URL is a public host (blocks SSRF against loopback/private/metadata IPs)."""
    try:
        parsed = urlparse(normalize_url(target_url))
        host = parsed.hostname
        if not host:
            return False, "", "Invalid hostname"
        if host.lower() in ("localhost", "localhost.localdomain") or host.endswith(".internal"):
            return False, host, "Internal/localhost addresses are blocked for security"
        # v6.0.0 - native Tor .onion targets are public only via the onion network.
        if host.lower().endswith(".onion"):
            return True, "onion-network", ""
        infos = socket.getaddrinfo(host, None)
        resolved_ip = infos[0][4][0] if infos else ""
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            ):
                return False, ip_str, f"Private/metadata IP target ({ip_str}) is blocked"
        return True, resolved_ip, ""
    except Exception as e:
        return False, "", f"DNS resolution failed: {e}"


def detect_cloud_and_waf(headers_lower: dict[str, str]) -> tuple[str, str]:
    srv = f"{headers_lower.get('server', '')} {headers_lower.get('via', '')} {headers_lower.get('x-powered-by', '')}".lower()
    cloud = "Origin / Direct Server"
    waf = "None Detected"

    if "cloudflare" in srv or "cf-ray" in headers_lower:
        cloud = "Cloudflare Edge"
        waf = "Cloudflare WAF / Bot Shield"
    elif "vercel" in srv or "x-vercel-id" in headers_lower:
        cloud = "Vercel Edge Cloud"
    elif "render" in srv or "x-render-origin-server" in headers_lower:
        cloud = "Render Cloud"
    elif "railway" in srv:
        cloud = "Railway Cloud"
    elif "amazonaws" in srv or "x-amz-cf-id" in headers_lower or "x-amzn-requestid" in headers_lower:
        cloud = "AWS CloudFront / ALB"
        if "awselb" in srv or "x-amzn-waf" in headers_lower:
            waf = "AWS WAF"
    elif "akamai" in srv or "x-akamai-transformed" in headers_lower:
        cloud = "Akamai CDN"
        waf = "Akamai Kona / App & API Protector"
    elif "sucuri" in srv or "x-sucuri-id" in headers_lower:
        waf = "Sucuri CloudProxy WAF"
    elif "incap" in srv or "x-iinfo" in headers_lower:
        waf = "Imperva Incapsula WAF"
    elif "nginx" in srv:
        cloud = "Nginx Reverse Proxy"
    elif "apache" in srv:
        cloud = "Apache HTTP Server"

    return cloud, waf


def inspect_tls_cert(host: str, port: int = 443) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                return {
                    "tls_version": ssock.version() or "TLS",
                    "cipher": ssock.cipher()[0] if ssock.cipher() else "Unknown",
                    "issuer": issuer.get("organizationName") or issuer.get("commonName") or "Trusted CA",
                    "common_name": subject.get("commonName") or host,
                    "not_after": cert.get("notAfter", ""),
                    "valid": True,
                }
    except Exception as e:
        return {"tls_version": "Unavailable", "valid": False, "error": str(e)[:120]}


async def audit_website_detailed(
    target_url: str,
    auth_headers: dict[str, str] | None = None,
) -> dict:
    target_url = normalize_url(target_url)
    parsed = urlparse(target_url)
    host = parsed.hostname or target_url

    allowed, resolved_ip, block_reason = is_public_target(target_url)
    if not allowed:
        finding = {
            "severity": "High",
            "category": "Target Validation / DNS Error",
            "title_en": "Target Validation Failed or Unreachable",
            "title_hi": "टारगेट URL मान्य नहीं है या DNS रिज़ॉल्व नहीं हुआ",
            "exact_location": target_url,
            "masked_preview": block_reason[:120],
            "attack_risk_en": block_reason,
            "attack_risk_hi": f"स्कैन नहीं चल पाया: {block_reason}",
            "voice_narration_en": f"Could not audit {target_url}. {block_reason}",
            "voice_narration_hi": f"टारगेट {target_url} पर स्कैन पूरा नहीं हो पाया: {block_reason}",
            "remediation_code": "# Verify public domain DNS and HTTPS availability.",
        }
        return {
            "findings": [finding],
            "xray_modules": {
                "server_origin": {"hostname": host, "server_ip": resolved_ip or "Unresolved", "cloud_provider": "Unknown", "waf": "Unknown", "ssl_active": False, "tech_stack": []},
                "github_public_audit": {"is_public": False, "owner_warning_hi": "टारगेट सत्यापित नहीं हो पाया।", "owner_warning_en": block_reason, "exposed_files": []},
                "data_leak_check": {"all_data_exposed": False, "cors_wildcard": False, "firebase_open_db": False, "verdict_hi": block_reason, "verdict_en": block_reason},
                "reverse_engineering": {"manifest_flags": [], "extracted_api_urls": [], "hardcoded_keys_found": 0},
            },
        }

    findings: list[dict] = []
    extracted_urls: list[str] = []
    exposed_configs: list[str] = []
    headers_lower: dict[str, str] = {}
    cloud_provider = "Origin / Direct Server"
    waf_detected = "None Detected"
    ssl_active = parsed.scheme == "https"
    tls_info = inspect_tls_cert(host) if ssl_active else {"valid": False, "tls_version": "None (HTTP)"}
    cors_wildcard = False
    is_github_public = False
    gh_exposed_files: list[str] = []

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True, verify=False) as client:
        # Special GitHub Public Repo X-Ray
        if "github.com" in host.lower():
            parts = [p for p in parsed.path.strip("/").split("/") if p]
            if len(parts) >= 2:
                owner, repo = parts[0], parts[1].replace(".git", "")
                try:
                    gh_resp = await client.get(
                        f"https://api.github.com/repos/{owner}/{repo}",
                        headers={"User-Agent": "KavachScan-Pro-Auditor"},
                    )
                    if gh_resp.status_code == 200:
                        gh_meta = gh_resp.json()
                        is_github_public = not gh_meta.get("private", False)
                        if is_github_public:
                            tree_resp = await client.get(
                                f"https://api.github.com/repos/{owner}/{repo}/contents",
                                headers={"User-Agent": "KavachScan-Pro-Auditor"},
                            )
                            if tree_resp.status_code == 200 and isinstance(tree_resp.json(), list):
                                for item in tree_resp.json():
                                    iname = item.get("name", "")
                                    if iname.lower() in (".env", ".env.local", ".env.production", "firebase.json", "google-services.json", "id_rsa", "secrets.json"):
                                        gh_exposed_files.append(iname)
                                        findings.append({
                                            "severity": "Critical",
                                            "confidence_level": "CONFIRMED LIVE (100%)",
                                            "category": "Exposed GitHub Secret / Config",
                                            "title_en": f"Sensitive File Committed in Public GitHub Repo ({iname})",
                                            "title_hi": f"पब्लिक GitHub रेपो में संवेदनशील फ़ाइल मिली ({iname})",
                                            "exact_location": f"github.com/{owner}/{repo}/blob/main/{iname}",
                                            "exact_file_location": f"github.com/{owner}/{repo}/blob/main/{iname}",
                                            "extracted_evidence": f"Public file visible via GitHub API: {iname}",
                                            "masked_preview": iname,
                                            "attack_risk_en": f"Anyone can read {iname} directly from the public GitHub repository.",
                                            "attack_risk_hi": f"कोई भी व्यक्ति आपकी पब्लिक GitHub रेपो से {iname} फ़ाइल पढ़ सकता है।",
                                            "voice_narration_en": f"Critical! Sensitive file {iname} is publicly visible in GitHub repo {owner}/{repo}.",
                                            "voice_narration_hi": f"गंभीर अलर्ट! आपकी पब्लिक गिटहब रेपो में {iname} फ़ाइल खुली पड़ी है। इसे तुरंत हटाएं और कीज़ रोटेट करें।",
                                            "remediation_code": f"git rm --cached {iname}\necho '{iname}' >> .gitignore\ngit commit -m 'Remove sensitive config'",
                                        })
                except Exception:
                    pass

        try:
            resp = await client.get(target_url)
        except Exception as e:
            findings.append({
                "severity": "High",
                "confidence_level": "CONFIGURATION GAP (95%)",
                "category": "Connection / TLS Error",
                "title_en": "Target Unreachable or TLS Handshake Failed",
                "title_hi": "वेबसाइट कनेक्ट नहीं हो पाई या SSL एरर आया",
                "exact_location": target_url,
                "exact_file_location": target_url,
                "extracted_evidence": f"TLS/Connection Exception: {str(e)[:120]}",
                "masked_preview": str(e)[:120],
                "attack_risk_en": "Broken SSL/TLS allows man-in-the-middle interception.",
                "attack_risk_hi": "गलत SSL सर्टिफिकेट से यूज़र का डेटा बीच में चोरी हो सकता है।",
                "voice_narration_en": f"Could not reach {target_url} securely. Check SSL certificate.",
                "voice_narration_hi": f"वेबसाइट {target_url} से सुरक्षित कनेक्शन नहीं बन पाया। अपना एस-एस-एल सर्टिफिकेट जांचें।",
                "remediation_code": "# Install a valid Let's Encrypt TLS certificate.",
            })
            return {
                "findings": findings,
                "xray_modules": {
                    "server_origin": {"hostname": host, "server_ip": resolved_ip, "cloud_provider": cloud_provider, "waf": waf_detected, "ssl_active": False, "tls": tls_info, "tech_stack": []},
                    "github_public_audit": {"is_public": is_github_public, "owner_warning_hi": "कनेक्शन एरर", "owner_warning_en": str(e)[:120], "exposed_files": gh_exposed_files},
                    "data_leak_check": {"all_data_exposed": False, "cors_wildcard": False, "firebase_open_db": False, "verdict_hi": "कनेक्शन पूरा नहीं हो सका।", "verdict_en": "Target unreachable."},
                    "reverse_engineering": {"manifest_flags": [], "extracted_api_urls": [], "hardcoded_keys_found": 0},
                },
            }

        ssl_active = str(resp.url).startswith("https://")
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        cloud_provider, waf_detected = detect_cloud_and_waf(headers_lower)

        # 1. HTTPS Check
        if str(resp.url).startswith("http://"):
            findings.append({
                "severity": "High",
                "confidence_level": "CONFIRMED LIVE (100%)",
                "category": "Insecure Protocol",
                "title_en": "Website Running Over Unencrypted HTTP",
                "title_hi": "वेबसाइट बिना SSL (HTTP) पर चल रही है",
                "exact_location": str(resp.url),
                "exact_file_location": str(resp.url),
                "extracted_evidence": f"Transport URL scheme is plain HTTP: {str(resp.url)[:120]}",
                "masked_preview": "http://",
                "attack_risk_en": "Login passwords submitted on HTTP pages are visible in plain text.",
                "attack_risk_hi": "HTTP पेज पर डाले गए पासवर्ड नेटवर्क पर साफ़ दिखाई देते हैं।",
                "voice_narration_en": "High risk! Your website uses HTTP instead of HTTPS. Passwords can be intercepted.",
                "voice_narration_hi": "सावधान! आपकी वेबसाइट बिना एस-एस-एल यानी एच-टी-टी-पी पर चल रही है, जहाँ से कोई भी पासवर्ड पढ़ सकता है।",
                "remediation_code": "server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
            })

        # 2. Wildcard CORS & Security Headers
        acao_val = headers_lower.get("access-control-allow-origin", "").strip()
        acac_val = headers_lower.get("access-control-allow-credentials", "").strip().lower()
        if acao_val == "*":
            cors_wildcard = True
            has_cred = acac_val == "true"
            findings.append({
                "severity": "High" if has_cred else "Medium",
                "confidence_level": "CONFIRMED LIVE (100%)" if has_cred else "CONFIGURATION GAP (95%)",
                "category": "CORS Misconfiguration",
                "title_en": (
                    "Wildcard CORS With Allow-Credentials: true"
                    if has_cred
                    else "Wildcard CORS Policy (Access-Control-Allow-Origin: *)"
                ),
                "title_hi": "असुरक्षित CORS पॉलिसी (*) चालू है",
                "exact_location": f"{resp.url} [Response Header]",
                "exact_file_location": f"{resp.url} [HTTP Response Headers]",
                "extracted_evidence": (
                    f"Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: {acac_val or 'absent'}"
                ),
                "masked_preview": "Access-Control-Allow-Origin: *",
                "attack_risk_en": "Any external malicious site can send cross-origin requests to your API.",
                "attack_risk_hi": "कोई भी बाहरी वेबसाइट आपके API से डेटा मांग सकती है।",
                "voice_narration_en": "CORS wildcard detected. Restrict allowed origins to your own domain.",
                "voice_narration_hi": "आपकी वेबसाइट पर ओपन CORS पॉलिसी लगी है, इसे केवल अपने डोमेन तक सीमित करें।",
                "remediation_code": f"Access-Control-Allow-Origin: https://{host}",
            })

        for h_key, (t_en, t_hi, fix_hdr) in REQUIRED_HEADERS.items():
            if h_key not in headers_lower:
                nginx_hdr = fix_hdr.replace(': ', ' "')
                findings.append({
                    "severity": "Low",
                    "confidence_level": "CONFIGURATION GAP (95%)",
                    "category": "Missing Security Header",
                    "title_en": t_en,
                    "title_hi": t_hi,
                    "exact_location": f"{resp.url} [HTTP Headers]",
                    "exact_file_location": f"{resp.url} [HTTP Headers]",
                    "extracted_evidence": f"HTTP {resp.status_code} Header Absent -> {h_key} not in response headers",
                    "masked_preview": f"Missing: {h_key}",
                    "attack_risk_en": f"Missing {h_key} increases exposure to XSS, clickjacking, or MIME sniffing.",
                    "attack_risk_hi": f"{h_key} हेडर न होने से वेबसाइट पर क्लिकजैकिंग या XSS का खतरा बढ़ता है।",
                    "voice_narration_en": f"{t_en} on {resp.url}. Add this header in your web server config.",
                    "voice_narration_hi": f"आपकी वेबसाइट पर {t_hi}। इसे सर्वर सेटिंग में जोड़ें।",
                    "remediation_code": f"# Nginx / Edge Header\nadd_header {nginx_hdr}\" always;",
                })

        # 3. Scan HTML + JS Bundles for Secrets & API / Cloud Endpoints
        html = resp.text[:500_000]
        findings.extend(scan_text_for_secrets(html, str(resp.url)))
        for api_hit in re.findall(r"(?:https?://[a-zA-Z0-9.-]+)?/api/[a-zA-Z0-9_./-]+|https?://[a-zA-Z0-9.-]*(?:firebaseio\.com|firebasedatabase\.app|s3\.amazonaws\.com|storage\.googleapis\.com)[a-zA-Z0-9_./-]*", html):
            if api_hit not in extracted_urls:
                is_cloud = any(k in api_hit.lower() for k in ("firebaseio.com", "firebasedatabase.app", "s3.amazonaws.com", "storage.googleapis.com"))
                if is_cloud:
                    extracted_urls.insert(0, api_hit[:120])
                elif len(extracted_urls) < 25:
                    extracted_urls.append(api_hit[:120])

        js_links = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', html, re.I)[:5]
        for js_src in js_links:
            full_js = urljoin(str(resp.url), js_src)
            try:
                js_resp = await client.get(full_js)
                if js_resp.status_code == 200:
                    js_txt = js_resp.text[:400_000]
                    findings.extend(scan_text_for_secrets(js_txt, full_js))
                    for api_hit in re.findall(r"(?:https?://[a-zA-Z0-9.-]+)?/api/[a-zA-Z0-9_./-]+|https?://[a-zA-Z0-9.-]*(?:firebaseio\.com|firebasedatabase\.app|s3\.amazonaws\.com|storage\.googleapis\.com)[a-zA-Z0-9_./-]*", js_txt):
                        if api_hit not in extracted_urls:
                            is_cloud = any(k in api_hit.lower() for k in ("firebaseio.com", "firebasedatabase.app", "s3.amazonaws.com", "storage.googleapis.com"))
                            if is_cloud:
                                extracted_urls.insert(0, api_hit[:120])
                            elif len(extracted_urls) < 25:
                                extracted_urls.append(api_hit[:120])
            except Exception:
                continue

        # 4. Probe Accidental Public Sensitive Files (read-only + strict content verification)
        for path, sev, t_en, t_hi in SENSITIVE_PATHS:
            probe_url = urljoin(str(resp.url), path)
            try:
                p_resp = await client.get(probe_url)
                if p_resp.status_code == 200 and len(p_resp.content) > 10 and _matches_sensitive_signature(path, p_resp):
                    exposed_configs.append(path)
                    is_conf_live = path not in ("/swagger.json", "/docs", "/firebase.json")
                    findings.append({
                        "severity": sev,
                        "confidence_level": "CONFIRMED LIVE (100%)" if is_conf_live else "CONFIGURATION GAP (95%)",
                        "category": "Exposed Sensitive File",
                        "title_en": t_en,
                        "title_hi": t_hi,
                        "exact_location": probe_url,
                        "exact_file_location": probe_url,
                        "extracted_evidence": f"HTTP {p_resp.status_code} {path} -> {p_resp.text[:100].replace(chr(10), ' ')}",
                        "masked_preview": p_resp.text[:80].replace("\n", " "),
                        "attack_risk_en": f"Publicly accessible {path} leaks internal server configuration, source code, or database records.",
                        "attack_risk_hi": f"आपकी वेबसाइट पर {path} पाथ पब्लिक रूप से खुला है, जहाँ से कोई भी अंदरूनी कॉन्फ़िग या डेटा देख सकता है।",
                        "voice_narration_en": f"Alert! {t_en} at {probe_url}. Restrict public access immediately.",
                        "voice_narration_hi": f"सावधान! आपकी वेबसाइट पर {t_hi} — लोकेशन है {probe_url}। इसे तुरंत लॉक करें।",
                        "remediation_code": "location ~ ^/(\\.(env|git)|dump\\.sql|backup\\.zip|actuator|server-status|swagger\\.json|docs|phpinfo\\.php) { deny all; return 403; }",
                    })
            except Exception:
                continue

        # 5. Authenticated Session Vault Deep-Scan (Inside-Login X-Ray)
        if auth_headers:
            for p_path in ["/api/profile", "/api/wallet", "/api/dashboard", "/api/admin"]:
                p_url = urljoin(str(resp.url), p_path)
                try:
                    auth_r = await client.get(p_url, headers=auth_headers)
                    guest_r = await client.get(p_url)
                    if auth_r.status_code == 200:
                        findings.extend(scan_text_for_secrets(auth_r.text[:100_000], f"{p_url} (Inside Login)"))
                        if guest_r.status_code == 200 and auth_r.text[:120] == guest_r.text[:120] and "<html" not in guest_r.text[:120].lower():
                            findings.append({
                                "severity": "High",
                                "confidence_level": "CONFIRMED LIVE (100%)",
                                "category": "Authenticated Session RBAC Check",
                                "title_en": f"Protected Route {p_path} Responds Without Session Auth",
                                "title_hi": f"लॉगिन के अंदर का रूट {p_path} बिना टोकन के भी खुल रहा है",
                                "exact_location": p_url,
                                "exact_file_location": p_url,
                                "extracted_evidence": f"Unauthenticated HTTP {guest_r.status_code} matched Auth HTTP {auth_r.status_code}",
                                "masked_preview": f"Guest={guest_r.status_code} vs Auth={auth_r.status_code}",
                                "attack_risk_en": f"Authenticated endpoint {p_path} returns identical response without session credentials.",
                                "attack_risk_hi": f"रूट {p_path} बिना सेशन टोकन के भी 200 OK दे रहा है।",
                                "remediation_code": "Enforce server-side Bearer JWT / Session verification middleware on all dashboard & wallet routes.",
                            })
                except Exception:
                    continue

    crit_count = sum(1 for f in findings if f.get("severity") == "Critical")
    secret_hits = sum(1 for f in findings if "Secret" in f.get("category", ""))
    tech_stack = []
    if headers_lower.get("server"):
        tech_stack.append(f"Server: {headers_lower['server']}")
    if headers_lower.get("x-powered-by"):
        tech_stack.append(f"Powered-By: {headers_lower['x-powered-by']}")
    if tls_info.get("valid"):
        tech_stack.append(f"{tls_info.get('tls_version')} ({tls_info.get('issuer')})")

    raw_set_cookies: list[str] = []
    if "resp" in locals():
        try:
            raw_set_cookies = resp.headers.get_list("set-cookie", split_commas=False)
        except Exception:
            sc_one = resp.headers.get("set-cookie")
            raw_set_cookies = [sc_one] if sc_one else []

    try:
        from scanner.auto_deep_engine import run_auto_web_deep_audit
        deep_pack = await run_auto_web_deep_audit(
            target_url=str(resp.url) if "resp" in locals() else target_url,
            headers_lower=headers_lower,
            html=html if "html" in locals() else "",
            set_cookies=raw_set_cookies,
            existing_findings=findings,
            extracted_urls=extracted_urls,
            auth_headers=auth_headers,
        )
        findings = deep_pack.get("findings", findings)
        extracted_urls = deep_pack.get("extracted_urls", extracted_urls)
        stack_info = deep_pack.get("stack_info") or {}
        stack_walkthroughs = deep_pack.get("tech_stack_walkthroughs") or []
        certin_playbook = deep_pack.get("certin_playbook") or {}
        extra_telem = deep_pack.get("extra_telemetry") or {}
    except Exception:
        stack_info = {"badges": []}
        stack_walkthroughs = []
        certin_playbook = {}
        extra_telem = {}

    merged_badges: list[str] = []
    for b in (stack_info.get("badges") or []) + tech_stack:
        if b and b not in merged_badges:
            merged_badges.append(b)

    crit_count = sum(1 for f in findings if f.get("severity") == "Critical")
    secret_hits = sum(1 for f in findings if "Secret" in f.get("category", "") or "JWT" in f.get("category", ""))

    xray_modules = {
        "server_origin": {
            "hostname": host,
            "server_ip": resolved_ip or "Unresolved",
            "cloud_provider": cloud_provider,
            "waf": waf_detected,
            "ssl_active": ssl_active,
            "tls": tls_info,
            "tech_stack": merged_badges or ["Live HTTP/TLS X-Ray"],
            "stack_details": stack_info,
        },
        "github_public_audit": {
            "is_public": is_github_public,
            "owner_warning_hi": (
                f"यह GitHub रेपो PUBLIC है! ({len(gh_exposed_files)} संवेदनशील फ़ाइलें मिलीं)"
                if is_github_public
                else "वेबसाइट सोर्स में कोई पब्लिक GitHub लीक नहीं मिला।"
            ),
            "owner_warning_en": (
                f"Public GitHub repository detected ({len(gh_exposed_files)} sensitive config files exposed)."
                if is_github_public
                else "No public GitHub repository leak detected in page source."
            ),
            "exposed_files": gh_exposed_files or exposed_configs,
        },
        "data_leak_check": {
            "all_data_exposed": crit_count > 0,
            "cors_wildcard": cors_wildcard or bool(extra_telem.get("cors_reflection")),
            "firebase_open_db": any("firebaseio.com" in u for u in extracted_urls),
            "verdict_hi": (
                "गंभीर खतरा! संवेदनशील कॉन्फ़िग या पब्लिक पाथ खुले मिले हैं।"
                if crit_count > 0
                else "मुख्य डेटाबेस और संवेदनशील कॉन्फ़िग लॉक पाए गए।"
            ),
            "verdict_en": (
                "Critical exposure detected on sensitive routes or public configs."
                if crit_count > 0
                else "No open database or critical config dump detected."
            ),
        },
        "reverse_engineering": {
            "manifest_flags": [f"WAF: {waf_detected}", f"JS Bundles: {len(js_links) if 'js_links' in locals() else 0}"],
            "extracted_api_urls": extracted_urls,
            "hardcoded_keys_found": secret_hits,
        },
        "tech_stack_badges": stack_info.get("badges") or [],
        "tech_stack_walkthroughs": stack_walkthroughs,
        "certin_playbook": certin_playbook,
        "auto_deep": extra_telem,
    }

    return {"findings": findings, "xray_modules": xray_modules}


async def audit_website(target_url: str) -> list[dict]:
    """Backward-compatible wrapper returning only findings."""
    res = await audit_website_detailed(target_url)
    return res["findings"]
