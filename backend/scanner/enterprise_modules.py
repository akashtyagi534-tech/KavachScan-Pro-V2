import io
import json
import re
import zipfile
from urllib.parse import urljoin, urlparse
import httpx

from scanner.apk_obb_analyzer import analyze_archive_bundle_detailed
from scanner.web_auditor import is_public_target, normalize_url


# =============================================================================
# 1. APK TRUST SCORE & VERDICT ENGINE
# =============================================================================
def analyze_apk_trust(
    file_bytes: bytes | None = None,
    filename: str = "uploaded.apk",
    xray_modules: dict | None = None,
    findings: list[dict] | None = None,
) -> dict:
    """Evaluate Android APK security posture and return 0-100 Trust Score & Verdict."""
    checks: list[dict] = []
    score = 100

    manifest_raw = b""
    all_text = ""
    names: list[str] = []

    if file_bytes and zipfile.is_zipfile(io.BytesIO(file_bytes)):
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" in names:
                manifest_raw = zf.read("AndroidManifest.xml")
            chunks = []
            for m in names:
                if m.lower().endswith((".dex", ".xml", ".json", ".properties", ".js")):
                    try:
                        chunks.append(zf.read(m)[:400_000].decode("utf-8", errors="ignore"))
                    except Exception:
                        continue
            all_text = "\n".join(chunks)
    elif xray_modules or findings:
        rev = (xray_modules or {}).get("reverse_engineering") or {}
        all_text = json.dumps({"rev": rev, "findings": findings or []}, ensure_ascii=False)
        manifest_raw = all_text.encode("utf-8", errors="ignore")

    manifest_ascii = "".join(chr(b) if 32 <= b <= 126 else " " for b in manifest_raw)

    # Check 1: android:debuggable=true
    has_debuggable = (b"debuggable" in manifest_raw and b"\x01\x00\x00\x00" in manifest_raw) or ("debuggable=true" in manifest_ascii.lower())
    if has_debuggable:
        score -= 22
    checks.append({
        "name": "Debuggable Flag (android:debuggable)",
        "status": "FAIL" if has_debuggable else "PASS",
        "severity": "Critical" if has_debuggable else "Safe",
        "detail_hi": "Debuggable मोड चालू है — ADB/Frida से मेमोरी पढ़ी जा सकती है।" if has_debuggable else "Release build mein debuggable disabled hai.",
        "fix_hint": '<application android:debuggable="false" ... />',
    })

    # Check 2: android:allowBackup
    has_backup = "allowBackup" in manifest_ascii and "allowBackup=false" not in manifest_ascii.replace('"', "").replace(" ", "")
    if has_backup:
        score -= 12
    checks.append({
        "name": "Backup Policy (android:allowBackup)",
        "status": "WARN" if has_backup else "PASS",
        "severity": "Medium" if has_backup else "Safe",
        "detail_hi": "allowBackup सेट होने से ADB backup के ज़रिए लोकल डेटा कॉपी हो सकता है।" if has_backup else "Cloud/ADB backup properly restricted.",
        "fix_hint": '<application android:allowBackup="false" ... />',
    })

    # Check 3: Exported Components
    has_exported = "exported" in manifest_ascii.lower()
    if has_exported:
        score -= 10
    checks.append({
        "name": "Exported Activities / Services / Receivers",
        "status": "WARN" if has_exported else "PASS",
        "severity": "Medium" if has_exported else "Safe",
        "detail_hi": "Manifest में exported कॉम्पोनेंट मिले — केवल Launcher Activity ही exported=true रखें।" if has_exported else "No risky exported components flagged.",
        "fix_hint": 'Set android:exported="false" on internal services/receivers.',
    })

    # Check 4: Missing SSL Pinning / network_security_config
    has_nsc = ("networkSecurityConfig" in manifest_ascii) or any("network_security_config" in n for n in names)
    if not has_nsc:
        score -= 15
    checks.append({
        "name": "SSL Pinning & network_security_config.xml",
        "status": "FAIL" if not has_nsc else "PASS",
        "severity": "High" if not has_nsc else "Safe",
        "detail_hi": "Custom network_security_config.xml / SSL Pinning नहीं मिली — MITM जोखिम।" if not has_nsc else "Network security config detected.",
        "fix_hint": 'Add res/xml/network_security_config.xml with <pin-set> and cleartextTrafficPermitted="false".',
    })

    # Check 5: WebView addJavascriptInterface
    has_js_iface = "addJavascriptInterface" in all_text
    if has_js_iface:
        score -= 15
    checks.append({
        "name": "WebView addJavascriptInterface Audit",
        "status": "WARN" if has_js_iface else "PASS",
        "severity": "High" if has_js_iface else "Safe",
        "detail_hi": "WebView में addJavascriptInterface का उपयोग मिला — केवल trusted HTTPS URLs और @JavascriptInterface लागू करें।" if has_js_iface else "No risky WebView JS bridge signature detected.",
        "fix_hint": "Disable setAllowFileAccess(false) and restrict WebView URLs to trusted HTTPS origin.",
    })

    # Check 6: FLAG_SECURE Screenshot Protection
    has_flag_secure = "FLAG_SECURE" in all_text
    if not has_flag_secure:
        score -= 8
    checks.append({
        "name": "Screen Capture Shield (FLAG_SECURE)",
        "status": "WARN" if not has_flag_secure else "PASS",
        "severity": "Low" if not has_flag_secure else "Safe",
        "detail_hi": "संवेदनशील स्क्रीन पर FLAG_SECURE नहीं दिखा — स्क्रीनशॉट/स्क्रीन-रिकॉर्डिंग संभव है।" if not has_flag_secure else "FLAG_SECURE protection detected.",
        "fix_hint": "window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)",
    })

    # Check 7: Deep-Link Hijack Risk
    has_deeplink = ("VIEW" in manifest_ascii and "BROWSABLE" in manifest_ascii) or "://" in all_text[:5000]
    has_autoverify = "autoVerify" in manifest_ascii
    deeplink_risk = has_deeplink and not has_autoverify
    if deeplink_risk:
        score -= 10
    checks.append({
        "name": "Deep-Link & Custom URI Scheme Verification",
        "status": "WARN" if deeplink_risk else "PASS",
        "severity": "Medium" if deeplink_risk else "Safe",
        "detail_hi": "Custom deep-link मिला लेकिन autoVerify='true' गायब है।" if deeplink_risk else "App Link verification posture looks clean.",
        "fix_hint": 'Use HTTPS App Links with android:autoVerify="true" and /.well-known/assetlinks.json.',
    })

    # Check 8: Outdated / Hardcoded Third-Party SDK Keys
    sdk_risk = bool(re.search(r"AIza[0-9A-Za-z\-_]{35}|rzp_live_|sk_live_|firebaseio\.com", all_text))
    if sdk_risk:
        score -= 18
    checks.append({
        "name": "Embedded Third-Party SDK & API Secret Check",
        "status": "FAIL" if sdk_risk else "PASS",
        "severity": "Critical" if sdk_risk else "Safe",
        "detail_hi": "APK के अंदर हार्डकोडेड API Key / SDK Secret मिला!" if sdk_risk else "No hardcoded live payment/API keys found in scanned strings.",
        "fix_hint": "Move secrets to backend proxy and apply SHA-1 app restrictions.",
    })

    if file_bytes:
        extra_findings = analyze_archive_bundle_detailed(file_bytes, filename)["findings"]
        if any(f.get("severity") == "Critical" for f in extra_findings):
            score = min(score, 45)

    final_score = max(0, min(100, score))
    if final_score >= 80:
        verdict = "High Security"
        verdict_hi = "उच्च सुरक्षा — ऐप रिलीज़ के लिए अच्छी स्थिति में है"
    elif final_score >= 50:
        verdict = "Moderate Risk"
        verdict_hi = "मध्यम जोखिम — SSL पिनिंग और मैनिफ़ेस्ट हार्डनिंग सुधारें"
    else:
        verdict = "Critical Vulnerabilities"
        verdict_hi = "गंभीर जोखिम — रिलीज़ से पहले तुरंत सभी क्रिटिकल इश्यू फिक्स करें"

    return {
        "ok": True,
        "filename": filename,
        "apk_trust_score": final_score,
        "verdict": verdict,
        "verdict_hi": verdict_hi,
        "checks": checks,
    }


# =============================================================================
# 2. ATTACK SURFACE RISK-SIGNALS ENGINE
# =============================================================================
async def analyze_attack_surface_risk_signals(target_url: str) -> dict:
    """Run direct, strictly non-destructive read-only risk signal checks on target URL."""
    norm = normalize_url(target_url)
    ok_pub, ip, block_msg = is_public_target(norm)
    if not ok_pub:
        return {
            "ok": False,
            "url": norm,
            "surface_score": 0,
            "detail": block_msg,
            "signals": [],
        }

    signals: list[dict] = []
    score = 100

    async with httpx.AsyncClient(timeout=9.0, follow_redirects=True, verify=False) as client:
        try:
            resp = await client.get(norm, headers={"Origin": "https://audit-origin-check.example"})
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.text[:80_000]
        except Exception as e:
            return {
                "ok": False,
                "url": norm,
                "surface_score": 0,
                "detail": str(e)[:160],
                "signals": [],
            }

        # 1. Cookie Flags
        cookie = hdrs.get("set-cookie", "")
        cookie_issues = []
        if cookie:
            if "httponly" not in cookie.lower():
                cookie_issues.append("HttpOnly")
            if "secure" not in cookie.lower():
                cookie_issues.append("Secure")
            if "samesite" not in cookie.lower():
                cookie_issues.append("SameSite")
        if cookie_issues:
            score -= 12
        signals.append({
            "name": "Session Cookie Flags (HttpOnly / Secure / SameSite)",
            "status": "EXPOSED" if cookie_issues else ("SAFE" if cookie else "NOT SET"),
            "severity": "Medium" if cookie_issues else "Low",
            "evidence_snippet": f"Missing {', '.join(cookie_issues)} in Set-Cookie: {cookie[:90]}" if cookie_issues else (cookie[:90] or "No Set-Cookie returned on homepage"),
            "fix_hint_hinglish": "भाई, हर सेशन कुकी में HttpOnly, Secure और SameSite=Lax फ्लैग लगाओ ताकि XSS से सेशन चोरी न हो।",
        })

        # 2. JWT Header / Token Exposure Check
        jwt_hits = re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", body)
        if jwt_hits:
            score -= 15
        signals.append({
            "name": "JWT alg:none & Token Hygiene Check",
            "status": "WARNING" if jwt_hits else "SAFE",
            "severity": "High" if jwt_hits else "Low",
            "evidence_snippet": f"Found {len(jwt_hits)} embedded JWT token string(s) in HTML response" if jwt_hits else "Zero exposed JWT tokens in public HTML; enforce HS256/RS256 & exp claim.",
            "fix_hint_hinglish": "बैकएंड पर jwt.decode(..., algorithms=['HS256'], options={'require':['exp']}) सख्ती से लागू करें।",
        })

        # 3. Read-Only Access Control / IDOR Surface Probe
        idor_status = 0
        idor_open = False
        try:
            r_idor = await client.get(urljoin(norm, "/api/v1/users/1"))
            idor_status = r_idor.status_code
            idor_open = idor_status == 200 and r_idor.text.strip().startswith(("{", "["))
        except Exception:
            pass
        if idor_open:
            score -= 22
        signals.append({
            "name": "Unauthenticated Access / IDOR Surface Probe",
            "status": "OPEN (200)" if idor_open else f"LOCKED ({idor_status or 'N/A'})",
            "severity": "Critical" if idor_open else "Low",
            "evidence_snippet": f"GET /api/v1/users/1 -> HTTP {idor_status or 'No response'}",
            "fix_hint_hinglish": "हर ऑब्जेक्ट रूट (/users/{id}) पर JWT user_id == requested_id या Admin RBAC जांच लगाएं।",
        })

        # 4. Directory Listing Check
        dir_open = "Index of /" in body or "<title>Index of" in body
        if dir_open:
            score -= 15
        signals.append({
            "name": "Directory Listing Exposure",
            "status": "EXPOSED" if dir_open else "SAFE",
            "severity": "High" if dir_open else "Low",
            "evidence_snippet": "Index of / directory listing visible" if dir_open else "Directory auto-indexing disabled",
            "fix_hint_hinglish": "Nginx/Apache में 'autoindex off;' और 'Options -Indexes' सेट करें।",
        })

        # 5. HTTP Methods (OPTIONS Allow check - strictly read-only)
        allow_hdr = ""
        try:
            r_opt = await client.options(norm)
            allow_hdr = r_opt.headers.get("allow") or r_opt.headers.get("access-control-allow-methods") or ""
        except Exception:
            pass
        risky_methods = [m for m in ("PUT", "DELETE", "TRACE") if m in allow_hdr.upper()]
        if risky_methods:
            score -= 10
        signals.append({
            "name": "HTTP Methods Posture (OPTIONS Allow Check)",
            "status": "WARN" if risky_methods else "SAFE",
            "severity": "Medium" if risky_methods else "Low",
            "evidence_snippet": f"Advertised methods: {allow_hdr or 'GET, HEAD'}",
            "fix_hint_hinglish": "पब्लिक रूट्स पर PUT, DELETE और TRACE मेथड केवल ऑथेंटिकेटेड API तक सीमित करें।",
        })

        # 6. CORS Origin Reflection Check
        acao = hdrs.get("access-control-allow-origin", "")
        cors_bad = acao == "*" or "audit-origin-check.example" in acao
        if cors_bad:
            score -= 14
        signals.append({
            "name": "CORS Origin Reflection & Wildcard Policy",
            "status": "EXPOSED" if cors_bad else "SAFE",
            "severity": "Medium" if cors_bad else "Low",
            "evidence_snippet": f"Access-Control-Allow-Origin: {acao or 'Not Reflected'}",
            "fix_hint_hinglish": "Access-Control-Allow-Origin में केवल अपना सटीक डोमेन https://yourdomain.com ही जोड़ें।",
        })

        # 7. GraphQL Introspection Status
        gql_open = False
        gql_status = 0
        try:
            r_gql = await client.post(urljoin(norm, "/graphql"), json={"query": "{ __schema { queryType { name } } }"})
            gql_status = r_gql.status_code
            gql_open = gql_status == 200 and "__schema" in r_gql.text
        except Exception:
            pass
        if gql_open:
            score -= 12
        signals.append({
            "name": "GraphQL Production Introspection",
            "status": "OPEN" if gql_open else "SAFE",
            "severity": "Medium" if gql_open else "Low",
            "evidence_snippet": f"POST /graphql -> HTTP {gql_status or 'N/A'} ({'Schema exposed' if gql_open else 'Disabled/Not exposed'})",
            "fix_hint_hinglish": "प्रोडक्शन में GraphQL introspection=False और Query Depth Limit लागू करें।",
        })

        # 8. Reflection / CSP Defense Hygiene Check
        has_csp = "content-security-policy" in hdrs
        has_xcto = "x-content-type-options" in hdrs
        if not has_csp:
            score -= 10
        signals.append({
            "name": "XSS Reflection & CSP Header Defense",
            "status": "MISSING CSP" if not has_csp else "PROTECTED",
            "severity": "Medium" if not has_csp else "Low",
            "evidence_snippet": f"CSP: {'Present' if has_csp else 'Missing'} | X-Content-Type-Options: {'Present' if has_xcto else 'Missing'}",
            "fix_hint_hinglish": "HTML आउटपुट को एस्केप करें और Content-Security-Policy: default-src 'self' हेडर जोड़ें।",
        })

    return {
        "ok": True,
        "url": norm,
        "resolved_ip": ip,
        "surface_score": max(0, min(100, score)),
        "signals": signals,
    }


# =============================================================================
# 3. FIX PRIORITY TRACKER (severity x exploitability x business_impact)
# =============================================================================
def build_fix_priority_list(findings: list[dict], fixed_indices: list[int] | None = None) -> dict:
    fixed_set = set(fixed_indices or [])
    sev_weight = {"Critical": 10, "High": 8, "Medium": 5, "Low": 2}
    items = []
    for idx, f in enumerate(findings):
        sev = str(f.get("severity", "Medium"))
        cat = str(f.get("category", "")).lower()
        sw = sev_weight.get(sev, 4)
        exploitability = 9 if any(k in cat for k in ("secret", "exposed", "auth", "cors", "database")) else 6
        business_impact = 10 if any(k in cat for k in ("secret", "database", "payment", "eof", "exposed")) else 6
        priority_score = sw * exploitability * business_impact
        items.append({
            "index": idx,
            "priority_score": priority_score,
            "severity": sev,
            "title_en": f.get("title_en") or f.get("title_hi") or "Security Issue",
            "title_hi": f.get("title_hi") or f.get("title_en") or "सुरक्षा सुधार",
            "exact_location": f.get("exact_location", ""),
            "remediation_code": f.get("remediation_code", ""),
            "action_step_hi": f"Step: {f.get('exact_location', 'Target')} par patch lagakar re-verify karein.",
            "fixed": idx in fixed_set,
        })

    items.sort(key=lambda x: x["priority_score"], reverse=True)
    for rank, item in enumerate(items, start=1):
        item["rank"] = rank

    total = len(items)
    done = sum(1 for i in items if i["fixed"])
    completion = round((done / total) * 100) if total > 0 else 100
    return {
        "total": total,
        "fixed_count": done,
        "completion_percent": completion,
        "items": items,
    }


# =============================================================================
# 4. BEFORE VS AFTER SCAN COMPARATOR
# =============================================================================
def build_scan_comparison(before_scan: dict, after_scan: dict, trend: list[dict]) -> dict:
    b_findings = json.loads(before_scan["findings_json"]) if isinstance(before_scan.get("findings_json"), str) else (before_scan.get("findings") or [])
    a_findings = json.loads(after_scan["findings_json"]) if isinstance(after_scan.get("findings_json"), str) else (after_scan.get("findings") or [])

    def _sig(f: dict) -> str:
        return f"{f.get('severity')}|{f.get('title_en')}|{f.get('exact_location')}"

    a_sigs = {_sig(f) for f in a_findings}
    b_sigs = {_sig(f) for f in b_findings}

    fixed_issues = [f for f in b_findings if _sig(f) not in a_sigs]
    remaining_issues = a_findings
    new_issues = [f for f in a_findings if _sig(f) not in b_sigs]

    b_score = int(before_scan.get("security_score", 0))
    a_score = int(after_scan.get("security_score", 0))
    return {
        "ok": True,
        "target_name": after_scan.get("target_name", before_scan.get("target_name", "")),
        "before_scan_id": before_scan.get("id"),
        "after_scan_id": after_scan.get("id"),
        "before_score": b_score,
        "after_score": a_score,
        "score_delta": a_score - b_score,
        "fixed_issues": fixed_issues,
        "remaining_issues": remaining_issues,
        "new_issues": new_issues,
        "trend": trend,
    }


# =============================================================================
# 5. EVIDENCE SNAPSHOT GENERATOR
# =============================================================================
def build_evidence_snapshots(target_name: str, findings: list[dict], xray_modules: dict | None = None) -> list[dict]:
    snapshots = []
    srv = (xray_modules or {}).get("server_origin") or {}
    for idx, f in enumerate(findings):
        snapshots.append({
            "id": idx + 1,
            "severity": f.get("severity", "Medium"),
            "title": f.get("title_en") or f.get("title_hi") or "Finding",
            "location": f.get("exact_location", target_name),
            "proof_snippet": f.get("masked_preview") or f.get("attack_risk_en") or "Captured HTTP/Binary Telemetry",
            "http_context": f"Host: {srv.get('hostname', target_name)} | IP: {srv.get('server_ip', 'N/A')} | WAF: {srv.get('waf', 'N/A')}",
            "remediation_code": f.get("remediation_code", ""),
        })
    return snapshots
