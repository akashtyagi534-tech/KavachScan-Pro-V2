"""KavachScan Pro Max v4.3.0 — 8 Live Hacker-View Read-Only PoC, Burp Repeater & MITM Lab Tools.

All probes are strictly read-only, non-destructive, 8s-timeout bounded, and
enforced through is_public_target SSRF guards.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import re
import socket
import time
import zipfile
from urllib.parse import urljoin, urlparse

import httpx

from scanner.secrets_engine import (
    is_ignored_framework_url,
    mask_secret,
    scan_text_for_secrets,
)
from scanner.web_auditor import inspect_tls_cert, is_public_target, normalize_url

_WEAK_JWT_SECRETS = (
    "secret",
    "password",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "changeme",
    "your-256-bit-secret",
    "my_secret_key",
    "jwt_secret",
    "supersecret",
    "secretkey",
    "test",
    "dev",
    "development",
    "default",
    "12345",
    "letmein",
    "kavach",
    "token_secret",
)

_SENSITIVE_POC_PATHS = (
    ("/.env", "Critical", "Environment Variables & Secrets File"),
    ("/.git/HEAD", "Critical", "Git HEAD Reference Metadata"),
    ("/wp-config.php.bak", "Critical", "WordPress DB Config Backup"),
    ("/backup.zip", "Critical", "Compressed Site Backup Archive"),
    ("/phpinfo.php", "High", "PHP Runtime Configuration Page"),
    ("/server-status", "Medium", "Apache Mod_Status Diagnostics"),
    ("/actuator/env", "Critical", "Spring Boot Actuator Env"),
    ("/api/swagger.json", "Medium", "OpenAPI / Swagger Specification"),
    ("/.well-known/security.txt", "Info", "RFC 9116 Security Contact File"),
)

_CLOUDFLARE_CIDRS = (
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("131.0.72.0/22"),
)


def _is_cloudflare_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version != 4:
            return False
        return any(addr in net for net in _CLOUDFLARE_CIDRS)
    except Exception:
        return False


def _extract_root_domain(host: str) -> str:
    clean = (host or "").lower().strip().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    second_level = {"co", "com", "org", "net", "gov", "ac", "edu"}
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in second_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _redact_preview_text(raw: str, limit: int = 120) -> str:
    cleaned = re.sub(r"[\r\n\t]+", " ", (raw or "").strip())
    # Mask values after = or : for sensitive keys while preserving key context
    cleaned = re.sub(
        r"(?i)([a-z0-9_]*(?:key|secret|token|pass|pwd|dsn|url|auth)[a-z0-9_]*\s*[:=]\s*)([^\s,;]{4,})",
        r"\1****",
        cleaned,
    )
    return cleaned[:limit]


async def _resolve_public_ipv4(hostname: str) -> str | None:
    def _lookup() -> str | None:
        try:
            infos = socket.getaddrinfo(hostname, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
            for item in infos:
                ip = item[4][0]
                addr = ipaddress.ip_address(ip)
                if not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast):
                    return ip
        except Exception:
            return None
        return None

    return await asyncio.to_thread(_lookup)


# ---------------------------------------------------------------------------
# 1. ORIGIN IP MAPPER (CRT.SH + SUBDOMAIN CDN BYPASS EXPOSURE AUDIT)
# ---------------------------------------------------------------------------
async def run_origin_ip_mapper(target_url: str) -> dict:
    norm = normalize_url(target_url)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid host")

    parsed = urlparse(norm)
    host = (parsed.hostname or "").lower()
    root_domain = _extract_root_domain(host)

    cdn_detected = "None Detected"
    root_headers: dict[str, str] = {}
    ct_subdomains: list[str] = []

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
        async def _probe_root():
            try:
                r = await client.get(norm, headers={"User-Agent": "KavachScan-PoC-Mapper/4.0"})
                return {k.lower(): v for k, v in r.headers.items()}
            except Exception:
                return {}

        async def _query_crt_sh():
            try:
                cr = await client.get(
                    f"https://crt.sh/?q=%25.{root_domain}&output=json",
                    headers={"User-Agent": "KavachScan-PoC-Mapper/4.0"},
                )
                if cr.status_code == 200 and cr.text.strip().startswith("["):
                    rows = cr.json()[:80]
                    names: set[str] = set()
                    for row in rows:
                        nv = str(row.get("name_value") or "")
                        for line in nv.splitlines():
                            cand = line.strip().lower().lstrip("*.")
                            if cand and cand.endswith(root_domain) and cand != host and " " not in cand:
                                names.add(cand)
                    return sorted(names)[:8]
            except Exception:
                return []
            return []

        root_headers, ct_subdomains = await asyncio.gather(_probe_root(), _query_crt_sh())

    srv = root_headers.get("server", "").lower()
    if "cf-ray" in root_headers or "cloudflare" in srv or _is_cloudflare_ip(resolved_ip or ""):
        cdn_detected = "Cloudflare"
    elif "cloudfront" in str(root_headers.get("via", "")).lower() or "x-amz-cf-id" in root_headers:
        cdn_detected = "AWS CloudFront"
    elif "x-served-by" in root_headers and "cache-" in root_headers.get("x-served-by", "").lower():
        cdn_detected = "Fastly CDN"
    elif "x-vercel-id" in root_headers:
        cdn_detected = "Vercel Edge"
    elif "akamai" in srv or "x-akamai-transformed" in root_headers:
        cdn_detected = "Akamai CDN"

    common_prefixes = ("direct", "origin", "mail", "cpanel", "dev", "staging", "api", "old")
    candidates: list[str] = [f"{p}.{root_domain}" for p in common_prefixes]
    for s in ct_subdomains:
        if s not in candidates:
            candidates.append(s)
    candidates = candidates[:14]

    async def _check_sub(sub: str) -> dict:
        ip = await _resolve_public_ipv4(sub)
        is_cf = bool(ip and _is_cloudflare_ip(ip))
        same_as_root = bool(ip and resolved_ip and ip == resolved_ip)
        direct_leak = bool(ip and not is_cf and not same_as_root)
        return {
            "subdomain": sub,
            "resolved_ip": ip or "unresolved",
            "behind_cdn": is_cf,
            "potential_origin_leak": direct_leak,
        }

    checked = await asyncio.gather(*[_check_sub(c) for c in candidates])
    resolved_list = [c for c in checked if c["resolved_ip"] != "unresolved"]
    exposed_origins = [c for c in resolved_list if c["potential_origin_leak"]]
    is_cdn_bypass_risk = cdn_detected != "None Detected" and len(exposed_origins) > 0

    fix_patch = (
        "# 1. Restrict Origin Port 80/443 strictly to Cloudflare IPs (UFW/iptables)\n"
        "# ufw allow from 173.245.48.0/20 to any port 443\n"
        "# ufw deny 80/tcp && ufw deny 443/tcp  (after allowlisting all CDN CIDR ranges)\n"
        "# 2. Enable Cloudflare Authenticated Origin Pulls (mTLS) in Nginx:\n"
        "ssl_client_certificate /etc/nginx/certs/cloudflare-origin-pull.pem;\n"
        "ssl_verify_client on;\n"
        "# 3. Proxy mail/staging/api subdomains or move to isolated VPN host IPs."
    )

    if is_cdn_bypass_risk:
        top_exp = exposed_origins[0]
        entry_pt = f"{top_exp['subdomain']} -> Direct Public IP {top_exp['resolved_ip']} (while {host} sits behind {cdn_detected})"
        sev = "High"
        summary = f"{cdn_detected} protects {host} ({resolved_ip}), but {len(exposed_origins)} subdomain(s) resolve to direct non-CDN IP(s)."
        how_sec = (
            f"Root domain {host} par {cdn_detected} WAF laga hai, lekin {top_exp['subdomain']} seedhe server IP {top_exp['resolved_ip']} par khula hai. "
            "Server firewall par sirf CDN IPs allow karein aur Authenticated Origin Pulls ON karein."
        )
    elif exposed_origins:
        top_exp = exposed_origins[0]
        entry_pt = f"{top_exp['subdomain']} -> {top_exp['resolved_ip']} (No CDN/WAF Proxy on root {host})"
        sev = "Medium"
        summary = f"Resolved {len(resolved_list)} active subdomain(s); root {host} resolves directly to {resolved_ip} without CDN proxy."
        how_sec = (
            "Root domain aur internal/staging subdomains par Cloudflare/CDN proxy ON karein aur direct origin server ports lock karein."
        )
    else:
        entry_pt = f"{host} ({resolved_ip}) — No leaked direct origin subdomain detected"
        sev = "Safe"
        summary = f"Checked {len(candidates)} subdomains + crt.sh CT logs; no unproxied direct origin IP bypass detected."
        how_sec = "Badhiya! Koi alag direct origin IP subdomain leak nahi mila; origin firewall strict rakhein."

    pdf_finding = {
        "severity": "Low" if sev == "Safe" else sev,
        "category": "Origin IP & CDN Bypass Audit",
        "title_en": f"Origin IP & Subdomain CDN Mapping ({host})",
        "title_hi": f"{host} Origin IP aur Subdomain Exposure Check",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Attacker crt.sh CT logs aur direct/staging/mail subdomains se CDN/WAF ke peeche chhupa real Origin IP nikal kar seedhe backend port hit karne ki koshish karta hai.",
        "safe_poc_command": f"curl -s 'https://crt.sh/?q=%25.{root_domain}&output=json' | head -c 300",
        "live_proof_preview": summary[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "origin_ip_mapper",
        "title": "Origin IP & CDN Bypass Mapper",
        "severity": sev,
        "target_host": host,
        "root_domain": root_domain,
        "root_ip": resolved_ip,
        "cdn_detected": cdn_detected,
        "ct_subdomains": ct_subdomains,
        "subdomains_checked": checked,
        "exposed_origins": exposed_origins,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 2. JWT AUDITOR (SAFE DECODE + ALG/EXP/WEAK-SECRET AUDIT)
# ---------------------------------------------------------------------------
def _b64url_decode(segment: str) -> bytes:
    rem = len(segment) % 4
    padded = segment + ("=" * (4 - rem) if rem else "")
    return base64.urlsafe_b64decode(padded.encode("utf-8"))


def run_jwt_auditor(token: str) -> dict:
    raw = (token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    parts = raw.split(".")
    if len(parts) < 2:
        raise ValueError("Invalid JWT format. Expected eyJheader.payload.signature")

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8", errors="replace"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8", errors="replace"))
    except Exception as exc:
        raise ValueError(f"Could not Base64Url-decode JWT: {str(exc)[:80]}")

    alg = str(header.get("alg") or "unknown")
    sig_present = len(parts) == 3 and bool(parts[2].strip())
    issues: list[str] = []
    matched_weak_secret: str | None = None
    severity = "Safe"

    if alg.lower() == "none" or not sig_present:
        issues.append("CRITICAL: Token uses alg='none' or empty signature — anyone can alter claims if server fails to reject unsigned tokens.")
        severity = "Critical"

    if alg.upper() == "HS256" and len(parts) == 3 and parts[2]:
        signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
        try:
            sig_bytes = _b64url_decode(parts[2])
            for candidate in _WEAK_JWT_SECRETS:
                calc = hmac.new(candidate.encode("utf-8"), signing_input, hashlib.sha256).digest()
                if hmac.compare_digest(calc, sig_bytes):
                    matched_weak_secret = candidate
                    issues.append(f"CRITICAL: HS256 signature verified using common weak/default dev secret ('{candidate}').")
                    severity = "Critical"
                    break
        except Exception:
            pass

    now_ts = int(time.time())
    exp_val = payload.get("exp")
    if exp_val is None:
        issues.append("MEDIUM: Missing 'exp' expiration claim — leaked tokens remain valid indefinitely.")
        if severity == "Safe":
            severity = "Medium"
    elif isinstance(exp_val, (int, float)) and exp_val < now_ts:
        issues.append("INFO: Token 'exp' timestamp is already expired (verify backend enforces exp).")
        if severity == "Safe":
            severity = "Low"

    priv_keys = [k for k in ("role", "roles", "is_admin", "admin", "scope", "permissions") if k in payload]
    if priv_keys and severity in ("Safe", "Low"):
        issues.append(f"INFO: Authorization claims present ({', '.join(priv_keys)}) — verify server validates signature & DB RBAC.")

    observed_role = payload.get("role") or payload.get("is_admin") or payload.get("scope") or "user"
    conceptual_preview = {
        "observed_alg": alg,
        "observed_role_claim": observed_role,
        "signature_status": (
            f"Weak Dev Secret ('{matched_weak_secret}')"
            if matched_weak_secret
            else ("Unsigned / alg=none" if (alg.lower() == "none" or not sig_present) else "Signed (Not cracked by weak list)")
        ),
        "risk_explanation_hi": (
            "Agar backend strict `algorithms=['HS256']` aur 256-bit random secret enforce nahi karta, toh role/admin claim trust karne se privilege escalation khatra ban jata hai."
        ),
    }

    entry_pt = f"JWT Token Header (alg={alg}, exp={'present' if exp_val is not None else 'MISSING'})"
    how_sec = (
        f"Token audit mein {len(issues)} issue(s) mile ({alg}). "
        "Hamesha backend par `algorithms=['HS256']` ya `'RS256'` whitelist karein, `alg: 'none'` block karein, `exp` mandatory rakhein, aur min 32+ random bytes env secret use karein."
    ) if issues else (
        f"Token structure clean hai (alg={alg}, exp present, weak wordlist match nahi mila). Production mein 256-bit secret rotation maintain rakhein."
    )

    fix_patch = (
        "# Python (PyJWT) Hardened Validation\n"
        "import os, jwt\n"
        "JWT_SECRET = os.environ['JWT_SIGNING_SECRET']  # 32+ random bytes\n"
        "decoded = jwt.decode(token, JWT_SECRET, algorithms=['HS256'], options={'require': ['exp', 'sub']})\n\n"
        "// Node.js (jsonwebtoken) Hardened Validation\n"
        "jwt.verify(token, process.env.JWT_SIGNING_SECRET, { algorithms: ['HS256'], clockTolerance: 5 });"
    )

    summary = "; ".join(issues) if issues else f"JWT header alg={alg}, exp present, no weak default secret match."
    pdf_finding = {
        "severity": "Info" if severity == "Safe" else severity,
        "category": "JWT Security Auditor",
        "title_en": f"JWT Claim & Secret Strength Audit (alg={alg})",
        "title_hi": f"JWT Token Security Audit (alg={alg})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Agar app alg='none', empty signature ya common weak dev secret accept kare toh role/user_id claims par authentication bypass threat hota hai.",
        "safe_poc_command": "echo '<JWT_HEADER_B64>' | base64 -d",
        "live_proof_preview": summary[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "jwt_auditor",
        "title": "JWT Security & Claim Auditor",
        "severity": severity,
        "header": header,
        "payload": payload,
        "algorithm": alg,
        "weak_secret_matched": bool(matched_weak_secret),
        "weak_secret_label": matched_weak_secret,
        "issues": issues,
        "conceptual_preview": conceptual_preview,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 3. CLICKJACKING HEADER CHECKER + SAFE VISUAL DEMO
# ---------------------------------------------------------------------------
async def run_clickjack_check(target_url: str) -> dict:
    norm = normalize_url(target_url)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid host")

    cur = norm
    resp = None
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
        for _ in range(3):
            r = await client.get(cur, headers={"User-Agent": "KavachScan-Clickjack-Check/4.0"})
            resp = r
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                nxt = urljoin(cur, r.headers["location"])
                ok_n, _, _ = is_public_target(nxt)
                if not ok_n:
                    raise ValueError("Redirect host blocked by SSRF guard")
                cur = nxt
                continue
            break

    hl = {k.lower(): v for k, v in (resp.headers.items() if resp else [])}
    xfo = hl.get("x-frame-options", "").strip()
    csp = hl.get("content-security-policy", "").strip()
    fa_match = re.search(r"frame-ancestors\s+([^;]+)", csp, re.I)
    frame_ancestors = fa_match.group(1).strip() if fa_match else ""

    xfo_ok = xfo.upper() in ("DENY", "SAMEORIGIN")
    csp_ok = bool(frame_ancestors) and "*" not in frame_ancestors and ("'none'" in frame_ancestors.lower() or "'self'" in frame_ancestors.lower())
    clickjackable = not (xfo_ok or csp_ok)

    sev = "Medium" if clickjackable else "Safe"
    entry_pt = f"{cur} [Headers: X-Frame-Options={xfo or '(MISSING)'}, CSP frame-ancestors={frame_ancestors or '(MISSING)'}]"
    how_sec = (
        f"{cur} par X-Frame-Options aur CSP frame-ancestors dono missing/permissive hain — matlab yeh page kisi bhi third-party iframe mein load hokar UI redress (Clickjacking) dikha sakta hai. Dono lock headers turant lagao."
        if clickjackable
        else f"Surakshit! {cur} par frame protection active hai (XFO={xfo or 'N/A'}, frame-ancestors={frame_ancestors or 'N/A'})."
    )

    fix_patch = (
        "# Nginx\n"
        "add_header X-Frame-Options \"DENY\" always;\n"
        "add_header Content-Security-Policy \"frame-ancestors 'none';\" always;\n\n"
        "# Apache (.htaccess)\n"
        "Header always set X-Frame-Options \"DENY\"\n"
        "Header always append Content-Security-Policy \"frame-ancestors 'none';\"\n\n"
        "# FastAPI / Express Middleware\n"
        "res.setHeader('X-Frame-Options', 'DENY');\n"
        "res.setHeader('Content-Security-Policy', \"frame-ancestors 'none'\");"
    )

    summary = (
        "VULNERABLE: Page permits third-party iframe embedding (missing X-Frame-Options & CSP frame-ancestors)."
        if clickjackable
        else "PROTECTED: Frame embedding blocked via X-Frame-Options / CSP frame-ancestors."
    )

    pdf_finding = {
        "severity": "Info" if not clickjackable else "Medium",
        "category": "Clickjacking Frame Protection",
        "title_en": f"Clickjacking Iframe Embedding Check ({urlparse(cur).netloc})",
        "title_hi": f"Clickjacking Header Protection Audit ({urlparse(cur).netloc})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "X-Frame-Options aur frame-ancestors na hone par attacker ek decoy screen ke neeche aapki site ka sensitive action button invisible iframe mein rakhkar accidental clicks kara sakta hai.",
        "safe_poc_command": f"curl -sI --max-time 10 '{cur}' | grep -iE 'x-frame-options|content-security-policy'",
        "live_proof_preview": f"XFO={xfo or 'MISSING'} | frame-ancestors={frame_ancestors or 'MISSING'}",
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "clickjack_check",
        "title": "Clickjacking Frame Simulator",
        "severity": sev,
        "target_url": cur,
        "resolved_ip": resolved_ip,
        "clickjackable": clickjackable,
        "x_frame_options": xfo or "(MISSING)",
        "csp_frame_ancestors": frame_ancestors or "(MISSING)",
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 4. CONCURRENT SENSITIVE PATH EXPOSURE CHECKER
# ---------------------------------------------------------------------------
def _looks_like_exposed_path(path: str, status: int, body: str, ctype: str) -> bool:
    if status != 200:
        return False
    low = (body or "").lower()
    if "<html" in low and ("<!doctype" in low or "<title>" in low):
        if path == "/server-status" and "apache server status" in low:
            return True
        if path == "/phpinfo.php" and "php version" in low:
            return True
        return False
    if path == "/.env":
        return "=" in body
    if path == "/.git/HEAD":
        return "ref:" in low
    if path == "/wp-config.php.bak":
        return "db_name" in low or "<?php" in low
    if path == "/backup.zip":
        return body.startswith("PK") or "zip" in ctype.lower()
    if path == "/actuator/env":
        return "propertysources" in low or '"activeprofiles"' in low
    if path == "/api/swagger.json":
        return '"openapi"' in low or '"swagger"' in low or '"paths"' in low
    if path == "/.well-known/security.txt":
        return "contact:" in low
    return len(body.strip()) > 0


async def run_sensitive_paths_check(target_url: str) -> dict:
    norm = normalize_url(target_url)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid host")

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, verify=False) as client:
        async def _probe(path: str, base_sev: str, desc: str) -> dict:
            full_u = urljoin(norm, path)
            try:
                r = await client.get(full_u, headers={"User-Agent": "KavachScan-SensitivePath-Check/4.0"})
                txt = (r.text or "")[:1200]
                ctype = r.headers.get("content-type", "")
                exposed = _looks_like_exposed_path(path, r.status_code, txt, ctype)
                is_security_txt = path == "/.well-known/security.txt"
                preview = _redact_preview_text(txt, 120) if exposed else f"HTTP {r.status_code}"
                status_badge = (
                    ("PRESENT (RFC 9116)" if exposed else "MISSING (404)")
                    if is_security_txt
                    else ("EXPOSED!" if exposed else f"BLOCKED ({r.status_code})")
                )
                return {
                    "path": path,
                    "url": full_u,
                    "description": desc,
                    "status_code": r.status_code,
                    "exposed": False if is_security_txt else exposed,
                    "status_badge": status_badge,
                    "severity": ("Info" if is_security_txt else (base_sev if exposed else "Safe")),
                    "preview": preview,
                }
            except Exception as exc:
                return {
                    "path": path,
                    "url": full_u,
                    "description": desc,
                    "status_code": 0,
                    "exposed": False,
                    "status_badge": "TIMEOUT / BLOCKED",
                    "severity": "Safe",
                    "preview": str(exc)[:80],
                }

        results = list(await asyncio.gather(*[_probe(p, s, d) for p, s, d in _SENSITIVE_POC_PATHS]))

    exposed_items = [x for x in results if x["exposed"]]
    sev = exposed_items[0]["severity"] if exposed_items else "Safe"

    fix_patch = (
        "# Nginx: Block dotfiles, VCS, backups & framework actuator paths\n"
        "location ~* (^/\\.|wp-config\\.php\\.bak|backup\\.zip|phpinfo\\.php|server-status|actuator) {\n"
        "    deny all;\n"
        "    return 404;\n"
        "}\n\n"
        "# Apache (.htaccess)\n"
        "<FilesMatch \"^(\\.(env|git|htaccess)|wp-config\\.php\\.bak|phpinfo\\.php|backup\\.zip)\">\n"
        "    Require all denied\n"
        "</FilesMatch>"
    )

    if exposed_items:
        joined_paths = ", ".join(x["path"] for x in exposed_items[:4])
        entry_pt = f"{exposed_items[0]['url']} ({joined_paths})"
        summary = f"CRITICAL EXPOSURE: {len(exposed_items)} sensitive path(s) accessible publicly: {joined_paths}"
        how_sec = f"Alert! {joined_paths} browser/API par directly khul raha hai. Nginx/Apache par `deny all; return 404;` lagao aur leaked files server webroot se delete karo."
    else:
        entry_pt = f"{norm} [All 9 sensitive routes checked — 0 exposed]"
        summary = "All sensitive config, backup, git, actuator, and phpinfo paths blocked cleanly."
        how_sec = "Badhiya! Koi `.env`, `.git/HEAD`, `backup.zip` ya `/actuator/env` public webroot par khula nahi mila."

    pdf_finding = {
        "severity": "Info" if not exposed_items else sev,
        "category": "Sensitive Path Exposure Check",
        "title_en": f"Sensitive Dotfile & Backup Probing ({urlparse(norm).netloc})",
        "title_hi": f"Sensitive Paths & Dotfile Audit ({urlparse(norm).netloc})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Automated scanners pehle second mein `.env`, `.git/HEAD` aur `/backup.zip` check karke database passwords aur full source code download kar lete hain.",
        "safe_poc_command": f"curl -sI --max-time 8 '{urljoin(norm, exposed_items[0]['path'] if exposed_items else '/.env')}'",
        "live_proof_preview": summary[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "sensitive_paths",
        "title": "Sensitive Path Exposure Radar",
        "severity": sev,
        "target_url": norm,
        "resolved_ip": resolved_ip,
        "exposed_count": len(exposed_items),
        "paths": results,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 5. EMAIL SPOOF CHECKER (DNS-OVER-HTTPS SPF & DMARC AUDIT)
# ---------------------------------------------------------------------------
async def run_email_spoof_check(domain_or_url: str) -> dict:
    raw = (domain_or_url or "").strip()
    if not raw:
        raise ValueError("Domain or website URL is required")

    norm = normalize_url(raw)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private or invalid domain")

    host = (urlparse(norm).hostname or "").lower()
    domain = _extract_root_domain(host)

    async def _doh_txt(qname: str) -> list[str]:
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                r = await client.get(
                    "https://cloudflare-dns.com/dns-query",
                    params={"name": qname, "type": "TXT"},
                    headers={"Accept": "application/dns-json", "User-Agent": "KavachScan-DoH/4.0"},
                )
                if r.status_code == 200:
                    data = r.json()
                    ans = data.get("Answer") or []
                    return [str(a.get("data") or "").strip().strip('"').replace('" "', "") for a in ans]
        except Exception:
            return []
        return []

    root_txts, dmarc_txts = await asyncio.gather(_doh_txt(domain), _doh_txt(f"_dmarc.{domain}"))
    spf_records = [t for t in root_txts if t.lower().startswith("v=spf1")]
    dmarc_records = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]

    spf_val = spf_records[0] if spf_records else ""
    dmarc_val = dmarc_records[0] if dmarc_records else ""

    spf_weak = (not spf_val) or ("+all" in spf_val.lower()) or ("?all" in spf_val.lower())
    dmarc_policy_m = re.search(r"(?i)\bp=([a-z]+)", dmarc_val)
    dmarc_policy = dmarc_policy_m.group(1).lower() if dmarc_policy_m else "missing"
    dmarc_weak = dmarc_policy in ("missing", "none")

    spoofable = spf_weak or dmarc_weak
    sev = "High" if (not spf_val and not dmarc_val) else ("Medium" if spoofable else "Safe")

    fix_patch = (
        f"# Add these 2 TXT records in your DNS zone for {domain}:\n"
        f"@       IN TXT \"v=spf1 include:_spf.mx.cloudflare.net -all\"\n"
        f"_dmarc  IN TXT \"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:security@{domain}\""
    )

    entry_pt = f"DNS TXT ({domain}) -> SPF={spf_val or 'MISSING'} | _dmarc={dmarc_val or 'MISSING'}"
    if spoofable:
        how_sec = (
            f"Danger! {domain} par email spoofing mumkin hai (SPF: {'present' if spf_val else 'MISSING'}, DMARC: p={dmarc_policy}). "
            "Koi bhi aapke brand domain se fake CEO/payment phishing emails bhej sakta hai. DNS mein `v=spf1 ... -all` aur `_dmarc` par `p=reject` add karein."
        )
        summary = f"SPOOFABLE ({domain}): SPF={'weak/missing' if spf_weak else 'present'}, DMARC policy={dmarc_policy}."
    else:
        how_sec = f"Strong Email Shield! {domain} par SPF ({spf_val[:40]}) aur DMARC p={dmarc_policy} properly enforced hai."
        summary = f"PROTECTED ({domain}): SPF + DMARC (p={dmarc_policy}) configured."

    pdf_finding = {
        "severity": "Info" if not spoofable else sev,
        "category": "Email Spoofing (SPF & DMARC)",
        "title_en": f"DNS Email Spoofing Audit ({domain})",
        "title_hi": f"Domain Email Spoofing Check ({domain})",
        "exact_location": entry_pt,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "SPF `-all` aur DMARC `p=reject` missing hone par phishers aapke official `@domain` naam se employees ya customers ko fake emails bhej kar inbox mein deliver kara sakte hain.",
        "safe_poc_command": f"curl -s -H 'Accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=_dmarc.{domain}&type=TXT'",
        "live_proof_preview": entry_pt[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "email_spoof_check",
        "title": "Email Spoof & Phishing Shield (SPF/DMARC)",
        "severity": sev,
        "domain": domain,
        "resolved_ip": resolved_ip,
        "spoofable": spoofable,
        "spf_record": spf_val or "(MISSING)",
        "dmarc_record": dmarc_val or "(MISSING)",
        "dmarc_policy": dmarc_policy,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 6. APK X-RAY STRINGS & ENDPOINT MAP EXTRACTOR
# ---------------------------------------------------------------------------
def run_apk_xray_strings(file_bytes: bytes, filename: str = "target.apk") -> dict:
    if not file_bytes or not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        raise ValueError("Uploaded file is not a valid APK / ZIP package")

    urls: list[str] = []
    cloud_endpoints: list[str] = []
    exported_components: list[str] = []
    masked_secrets: list[dict] = []

    with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
        for name in zf.namelist():
            ln = name.lower()
            if ln == "androidmanifest.xml" or ln.endswith((".dex", ".json", ".properties", ".xml", ".js")):
                try:
                    raw = zf.read(name)[:1_800_000]
                except Exception:
                    continue
                ascii_runs = re.findall(rb"[ -~]{4,200}", raw)
                text = "\n".join(r.decode("ascii", errors="ignore") for r in ascii_runs)

                if ln == "androidmanifest.xml":
                    for flag in ("android:exported", "android:debuggable", "android:allowBackup", "usesCleartextTraffic", "scheme", "intent-filter"):
                        short_flag = flag.split(":")[-1]
                        if short_flag in text and flag not in exported_components:
                            exported_components.append(flag)

                for u in re.findall(r"https?://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9._/?=&%-]*)?", text):
                    if is_ignored_framework_url(u):
                        continue
                    if any(ck in u.lower() for ck in ("firebase", "supabase", "amazonaws.com", "s3.", "appspot.com", "storage.googleapis.com")):
                        if u[:140] not in cloud_endpoints and len(cloud_endpoints) < 12:
                            cloud_endpoints.append(u[:140])
                    elif u[:140] not in urls and len(urls) < 25:
                        urls.append(u[:140])

                for sf in scan_text_for_secrets(text[:250_000], f"{filename} -> {name}"):
                    if len(masked_secrets) < 10:
                        masked_secrets.append({
                            "title": sf.get("title_en", "Secret Pattern"),
                            "severity": sf.get("severity", "High"),
                            "location": sf.get("exact_location", name),
                            "masked": sf.get("masked_preview", "****"),
                            "extracted_evidence": sf.get("extracted_evidence", sf.get("masked_preview", "")),
                        })

    sev = (
        "Critical"
        if any(s["severity"] == "Critical" for s in masked_secrets)
        else ("High" if masked_secrets else ("Medium" if cloud_endpoints else ("Low" if urls else "Safe")))
    )

    fix_patch = (
        "<!-- 1. res/xml/network_security_config.xml (Disable Cleartext + Pin Production Leaf) -->\n"
        "<network-security-config>\n"
        "  <base-config cleartextTrafficPermitted=\"false\" />\n"
        "</network-security-config>\n\n"
        "# 2. proguard-rules.pro (R8 Obfuscation & Strip Debug Logs)\n"
        "-assumenosideeffects class android.util.Log { public static int d(...); public static int v(...); }\n"
        "-repackageclasses 'o'\n"
        "-allowaccessmodification"
    )

    entry_pt = f"{filename} -> AndroidManifest.xml & classes.dex ({len(urls)} URLs, {len(cloud_endpoints)} Cloud, {len(masked_secrets)} Keys)"
    how_sec = (
        f"{filename} ke APK X-Ray mein {len(urls)} API URLs, {len(cloud_endpoints)} Cloud endpoints aur {len(masked_secrets)} masked secret matches nikle. "
        "Hardcoded keys backend proxy mein shift karein, R8/ProGuard obfuscation ON rakhein, aur network_security_config.xml enforce karein."
    )
    summary = f"Extracted {len(urls)} API URL(s), {len(cloud_endpoints)} cloud endpoint(s), {len(exported_components)} manifest flags, {len(masked_secrets)} secret hit(s)."

    lit_ev = (
        f"URLs={', '.join(urls[:3]) or 'none'} | Cloud={', '.join(cloud_endpoints[:2]) or 'none'} | Secrets={', '.join(s.get('extracted_evidence', s['masked']) for s in masked_secrets[:2]) or '0'}"
    )
    pdf_finding = {
        "severity": "Info" if sev == "Safe" else sev,
        "category": "APK X-Ray String Map",
        "title_en": f"APK Endpoint & Secret X-Ray ({filename})",
        "title_hi": f"APK X-Ray Strings & Cloud Endpoint Map ({filename})",
        "exact_location": entry_pt,
        "exact_file_location": f"{filename} -> AndroidManifest.xml / classes.dex",
        "exact_entry_point": entry_pt,
        "extracted_evidence": lit_ev[:220],
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "APK file ko unzip/strings karke hackers sabse pehle hardcoded API URLs, Firebase/Supabase endpoints aur client keys nikal kar backend APIs probe karte hain.",
        "safe_poc_command": f"unzip -l '{filename}' | head -n 25",
        "live_proof_preview": lit_ev[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "apk_xray_strings",
        "title": "APK X-Ray Endpoints & Keys",
        "severity": sev,
        "filename": filename,
        "urls": urls,
        "cloud_endpoints": cloud_endpoints,
        "exported_components": exported_components,
        "masked_secrets": masked_secrets,
        "extracted_evidence": lit_ev[:220],
        "exact_file_location": f"{filename} -> AndroidManifest.xml / classes.dex",
        "summary": summary,
        "exact_entry_point": entry_pt,
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 7. BURP HTTP REPEATER & RAW WIRE INSPECTOR (READ-ONLY + SSRF-GUARDED)
# ---------------------------------------------------------------------------
_SENSITIVE_HDR_NAMES = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "proxy-authorization"}


def _redact_http_body(raw_body: str, limit: int = 1500) -> str:
    txt = (raw_body or "")[: max(limit * 2, 3000)]
    txt = re.sub(
        r"(?i)(Bearer\s+)([A-Za-z0-9._~+/-]{8,})",
        lambda m: f"{m.group(1)}{mask_secret(m.group(2))}",
        txt,
    )
    txt = re.sub(
        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
        lambda m: mask_secret(m.group(0)),
        txt,
    )
    txt = re.sub(
        r"(?i)([\"']?(?:password|secret|token|api_key|private_key)[\"']?\s*[:=]\s*[\"']?)([^\s\"',;}]{4,})",
        r"\1****",
        txt,
    )
    return txt[:limit]


async def run_http_repeater_check(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> dict:
    raw_url = (url or "").strip()
    if not raw_url:
        raise ValueError("Target URL is required")

    norm_method = (method or "GET").strip().upper()
    if norm_method not in ("GET", "HEAD", "OPTIONS"):
        raise ValueError("Only read-only methods (GET, HEAD, OPTIONS) are permitted")

    norm = normalize_url(raw_url)
    allowed, resolved_ip, reason = is_public_target(norm)
    if not allowed:
        raise ValueError(reason or "Blocked private, loopback, or invalid target")

    parsed = urlparse(norm)
    host_netloc = parsed.netloc
    path_q = parsed.path or "/"
    if parsed.query:
        path_q = f"{path_q}?{parsed.query}"

    req_headers: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if len(req_headers) >= 12:
            break
        k_clean = str(k or "").strip()
        v_clean = str(v or "").strip()
        if not k_clean or "\r" in k_clean or "\n" in k_clean or "\r" in v_clean or "\n" in v_clean:
            raise ValueError("Invalid control character in request header")
        if k_clean.lower() == "host":
            continue
        req_headers[k_clean[:80]] = v_clean[:400]

    if not any(k.lower() == "user-agent" for k in req_headers):
        req_headers["User-Agent"] = "KavachScan-BurpRepeater/4.3"

    req_lines = [f"{norm_method} {path_q} HTTP/1.1", f"Host: {host_netloc}"]
    for k, v in req_headers.items():
        disp_v = mask_secret(v) if k.lower() in _SENSITIVE_HDR_NAMES else v
        req_lines.append(f"{k}: {disp_v}")
    raw_request_wire = "\n".join(req_lines)

    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
            resp = await client.request(norm_method, norm, headers=req_headers)
    except Exception as exc:
        raise ValueError(f"HTTP Repeater request failed: {str(exc)[:140]}")
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    resp_hdrs_list: list[tuple[str, str]] = []
    resp_hdrs_lower: dict[str, str] = {}
    for k, v in resp.headers.items():
        lk = k.lower()
        disp_v = mask_secret(v) if lk in _SENSITIVE_HDR_NAMES else v
        resp_hdrs_list.append((k, disp_v))
        resp_hdrs_lower[lk] = v

    raw_body_preview = _redact_http_body(resp.text or "", limit=1500)
    status_phrase = resp.reason_phrase or ""
    resp_head_lines = [f"HTTP/1.1 {resp.status_code} {status_phrase}".strip()]
    resp_head_lines.extend(f"{k}: {v}" for k, v in resp_hdrs_list)
    raw_response_wire = "\n".join(resp_head_lines) + (f"\n\n{raw_body_preview}" if raw_body_preview else "")

    observations: list[dict] = []
    sent_origin = next((v for k, v in req_headers.items() if k.lower() == "origin"), "")
    sent_xfh = next((v for k, v in req_headers.items() if k.lower() == "x-forwarded-host"), "")
    acao = resp_hdrs_lower.get("access-control-allow-origin", "").strip()
    acac = resp_hdrs_lower.get("access-control-allow-credentials", "").strip().lower() == "true"
    loc_hdr = resp_hdrs_lower.get("location", "")

    if parsed.scheme == "http" and resp.status_code not in (301, 308):
        observations.append({
            "severity": "High",
            "title": f"Unencrypted HTTP Responds Without Forced HTTPS Redirect (HTTP {resp.status_code})",
            "detail": f"Plaintext {norm} returned HTTP {resp.status_code} instead of 301/308 redirect to https://{parsed.netloc}.",
        })

    if sent_origin and acao == sent_origin:
        observations.append({
            "severity": "High" if acac else "Medium",
            "title": f"CORS Origin Header Reflected ({'With Credentials!' if acac else 'Arbitrary Origin'})",
            "detail": f"Sent Origin: {sent_origin} -> Reflected Access-Control-Allow-Origin: {acao} (Credentials={acac}).",
        })
    elif acao == "*":
        observations.append({
            "severity": "High" if acac else "Medium",
            "title": "Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
            "detail": f"API permits cross-origin reads from any external site (Credentials={acac}).",
        })

    if sent_xfh and (
        sent_xfh.lower() in loc_hdr.lower()
        or sent_xfh.lower() in "\n".join(f"{k}:{v}" for k, v in resp_hdrs_list).lower()
        or sent_xfh.lower() in (resp.text or "")[:8000].lower()
    ):
        observations.append({
            "severity": "High",
            "title": f"X-Forwarded-Host Header Reflected ({sent_xfh})",
            "detail": f"Custom X-Forwarded-Host '{sent_xfh}' appeared in Location/response output (password-reset/cache poisoning vector).",
        })

    if parsed.scheme == "https" and "strict-transport-security" not in resp_hdrs_lower:
        observations.append({
            "severity": "Medium",
            "title": "Strict-Transport-Security (HSTS) Header Missing",
            "detail": "Browser may attempt plaintext HTTP first before upgrading, enabling SSL-strip on open Wi-Fi.",
        })

    if "x-frame-options" not in resp_hdrs_lower and "frame-ancestors" not in resp_hdrs_lower.get("content-security-policy", "").lower():
        observations.append({
            "severity": "Low",
            "title": "Clickjacking Headers Missing (X-Frame-Options / frame-ancestors)",
            "detail": "Response allows framing inside untrusted third-party pages.",
        })

    srv_banner = resp_hdrs_lower.get("server") or resp_hdrs_lower.get("x-powered-by")
    if srv_banner:
        observations.append({
            "severity": "Info",
            "title": f"Server / Stack Banner Disclosed ({srv_banner[:60]})",
            "detail": "Response exposes server/framework header metadata.",
        })

    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    highest_sev = "Safe"
    if observations:
        top_obs = max(observations, key=lambda o: sev_rank.get(o["severity"], 0))
        highest_sev = top_obs["severity"]

    fix_patch = (
        "# 1. Nginx Edge Hardening (Strict Host, HSTS, No Header Reflection)\n"
        f"if ($host !~* ^{re.escape(parsed.hostname or 'example.com')}$) {{ return 444; }}\n"
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n"
        "add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;\n\n"
        "# 2. FastAPI / Express Trusted Host & CORS Allowlist\n"
        f"# ALLOWED_ORIGINS = [\"https://{parsed.hostname}\"]  # Never echo arbitrary Origin or X-Forwarded-Host"
    )

    if observations and highest_sev in ("Critical", "High", "Medium"):
        obs_titles = "; ".join(o["title"] for o in observations[:3])
        entry_pt = f"{norm_method} {norm} -> HTTP {resp.status_code} ({obs_titles[:110]})"
        summary = f"HTTP {resp.status_code} ({elapsed_ms} ms) — Detected {len(observations)} observation(s): {obs_titles}"
        how_sec = (
            f"Live Burp Repeater check ({norm_method} {norm}) mein {observations[0]['title']} pakda gaya. "
            "Edge Nginx/Cloudflare par strict Host allowlist, HSTS, aur CORS Origin allowlist enforce karein."
        )
    else:
        entry_pt = f"{norm_method} {norm} -> HTTP {resp.status_code} ({elapsed_ms} ms)"
        summary = f"HTTP {resp.status_code} ({elapsed_ms} ms) — Clean wire response with zero CORS/Host-Header reflection."
        how_sec = f"Badhiya! {norm_method} {norm} ne koi CORS reflection, host poisoning ya cleartext vulnerability nahi dikhayi."

    conf_level = (
        "CONFIRMED LIVE (100%)"
        if highest_sev in ("Critical", "High")
        else ("CONFIGURATION GAP (95%)" if highest_sev in ("Medium", "Low") else "ADVISORY / HARDENING TIP")
    )

    pdf_finding = {
        "severity": "Info" if highest_sev == "Safe" else highest_sev,
        "confidence_level": conf_level,
        "category": "Burp HTTP Repeater Audit",
        "title_en": f"HTTP Repeater Wire Inspection ({norm_method} {parsed.netloc})",
        "title_hi": f"Burp HTTP Repeater Live Inspection ({norm_method} {parsed.netloc})",
        "exact_location": norm,
        "exact_file_location": norm,
        "exact_entry_point": entry_pt[:180],
        "extracted_evidence": (observations[0]["detail"] if observations else f"HTTP {resp.status_code} ({elapsed_ms} ms)")[:220],
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Attacker Burp Repeater se `Origin`, `X-Forwarded-Host` aur `http://` headers badal kar CORS token theft, password-reset poisoning aur downgrade checks karta hai.",
        "safe_poc_command": f"curl -sI --max-time 8 -X {norm_method} '{norm}'",
        "live_proof_preview": f"HTTP {resp.status_code} | {observations[0]['title'] if observations else 'Clean headers'}",
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
        "developer_ready_patch": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "http_repeater",
        "title": "Burp HTTP Repeater & Wire Inspector",
        "severity": highest_sev,
        "confidence_level": conf_level,
        "target_url": norm,
        "method": norm_method,
        "resolved_ip": resolved_ip,
        "status_code": resp.status_code,
        "latency_ms": elapsed_ms,
        "raw_request": raw_request_wire,
        "raw_response": raw_response_wire[:3200],
        "response_headers": dict(resp_hdrs_list),
        "body_preview": raw_body_preview,
        "observations": observations,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "exact_file_location": norm,
        "extracted_evidence": pdf_finding["extracted_evidence"],
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }


# ---------------------------------------------------------------------------
# 8. MITMPROXY / SSL PINNING TRAFFIC INTERCEPT SIMULATOR
# ---------------------------------------------------------------------------
async def run_mitm_intercept_check(
    url: str = "",
    uses_cleartext: bool = False,
    missing_pinning: bool = False,
    apk_name: str = "",
) -> dict:
    raw_u = (url or "").strip()
    if not raw_u and not uses_cleartext and not missing_pinning and not apk_name.strip():
        raise ValueError("Provide a target URL or APK transport flags (uses_cleartext / missing_pinning)")

    resolved_ip = "apk-static"
    host = apk_name.strip() or "client-app.apk"
    http_status = 0
    http_redirects_to_https = False
    https_status = 0
    hsts_header = ""
    hsts_active = False
    cleartext_downgrade_risk = False
    tls_info: dict = {"valid": False, "tls_version": "APK Static Audit Only", "issuer": "N/A", "not_after": ""}

    if raw_u:
        norm = normalize_url(raw_u)
        allowed, resolved_ip, reason = is_public_target(norm)
        if not allowed:
            raise ValueError(reason or "Blocked private or invalid host")
        parsed = urlparse(norm)
        host = parsed.hostname or norm
        path_part = parsed.path or "/"
        http_url = f"http://{parsed.netloc}{path_part}"
        https_url = f"https://{parsed.netloc}{path_part}"

        async def _probe_scheme(target_u: str) -> tuple[int, dict[str, str]]:
            try:
                async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
                    r = await client.get(target_u, headers={"User-Agent": "KavachScan-MITMCheck/4.3"})
                    return r.status_code, {k.lower(): v for k, v in r.headers.items()}
            except Exception:
                return 0, {}

        tls_task = asyncio.to_thread(inspect_tls_cert, host)
        (http_status, http_hdrs), (https_status, https_hdrs), tls_info = await asyncio.gather(
            _probe_scheme(http_url),
            _probe_scheme(https_url),
            tls_task,
        )

        loc = http_hdrs.get("location", "").lower()
        http_redirects_to_https = http_status in (301, 302, 307, 308) and loc.startswith("https://")
        if http_status > 0 and not http_redirects_to_https:
            cleartext_downgrade_risk = True

        hsts_header = https_hdrs.get("strict-transport-security", "")
        hsts_active = "max-age=" in hsts_header.lower() and not hsts_header.lower().startswith("max-age=0")

    effective_cleartext = bool(uses_cleartext or cleartext_downgrade_risk)
    effective_missing_pin = bool(missing_pinning)
    interceptable = bool(effective_cleartext or effective_missing_pin or (raw_u and not hsts_active))

    if effective_cleartext:
        risk_badge = "UNENCRYPTED / INTERCEPTABLE (MITM RISK)"
        sev = "Critical"
    elif effective_missing_pin:
        risk_badge = "PROXY-CA INTERCEPTABLE (MISSING SSL PINNING)"
        sev = "High"
    elif raw_u and not hsts_active:
        risk_badge = "PARTIAL TLS (HSTS HEADER MISSING)"
        sev = "Medium"
    else:
        risk_badge = "TLS PINNED & HSTS LOCKED"
        sev = "Safe"

    mitm_command = "mitmdump -p 8080 --set block_global=false -s inspect_api.py"
    mitm_script = (
        "# inspect_api.py — Passive Read-Only QA & TLS Pinning Auditor for mitmproxy\n"
        "from mitmproxy import http, ctx\n\n"
        "def response(flow: http.HTTPFlow) -> None:\n"
        "    scheme = flow.request.scheme.upper()\n"
        "    host_path = f\"{flow.request.pretty_host}{flow.request.path[:60]}\"\n"
        "    hsts = flow.response.headers.get('Strict-Transport-Security', 'MISSING')\n"
        "    has_auth = 'Authorization: <REDACTED>' if 'authorization' in flow.request.headers else 'No-Auth'\n"
        "    if scheme == 'HTTP':\n"
        "        ctx.log.warn(f'[MITM-CLEARTEXT] {flow.request.method} http://{host_path} ({has_auth})')\n"
        "    else:\n"
        "        ctx.log.info(f'[TLS-CHECK] {flow.request.method} https://{host_path} -> HTTP {flow.response.status_code} | HSTS={hsts} | {has_auth}')\n"
    )

    fix_patch = (
        "<!-- 1. Android res/xml/network_security_config.xml (Disable Cleartext + Pin Leaf SPKI) -->\n"
        "<network-security-config>\n"
        "  <base-config cleartextTrafficPermitted=\"false\" />\n"
        f"  <domain-config cleartextTrafficPermitted=\"false\">\n"
        f"    <domain includeSubdomains=\"true\">{host}</domain>\n"
        "    <pin-set expiration=\"2027-12-31\">\n"
        "      <pin digest=\"SHA-256\">REPLACE_WITH_BASE64_SPKI_PIN_HASH=</pin>\n"
        "    </pin-set>\n"
        "  </domain-config>\n"
        "</network-security-config>\n\n"
        "// 2. OkHttp CertificatePinner (Kotlin / Android)\n"
        f"val pinner = CertificatePinner.Builder().add(\"{host}\", \"sha256/REPLACE_WITH_BASE64_SPKI_PIN_HASH=\").build()\n\n"
        "# 3. Edge / Nginx Strict Redirect + HSTS Preload\n"
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;"
    )

    entry_pt = (
        f"{raw_u or apk_name or host} -> HTTP={http_status or 'N/A'} (Redirect={http_redirects_to_https}), "
        f"HSTS={'ON' if hsts_active else 'MISSING'}, APK_Cleartext={uses_cleartext}, Missing_Pin={missing_pinning}"
    )

    if effective_cleartext:
        summary = f"{risk_badge}: Unencrypted HTTP path allowed or cleartext traffic active on {host}."
        how_sec = (
            f"Danger! Public Wi-Fi par mitmproxy ya ARP-spoof se {host} ka plaintext traffic aur API calls dekhe ja sakte hain. "
            "Force 301 HTTPS redirect, HSTS preload, aur APK mein usesCleartextTraffic=\"false\" + network_security_config.xml lagayein."
        )
    elif effective_missing_pin or (raw_u and not hsts_active):
        summary = f"{risk_badge}: TLS {tls_info.get('tls_version', 'Active')}, lekin HSTS ya Certificate Pinning missing hai."
        how_sec = (
            f"{host} par HSTS header ya Certificate Pinning na hone se user-installed proxy CA (Burp/mitmproxy) traffic decrypt kar sakta hai. "
            "OkHttp CertificatePinner + SHA-256 SPKI pin-set aur HSTS preload enforce karein."
        )
    else:
        summary = f"{risk_badge}: HTTPS enforced, HSTS ({hsts_header[:50]}) active, TLS {tls_info.get('tls_version')} valid."
        how_sec = f"Strong Shield! {host} par forced HTTPS, valid TLS certificate aur HSTS properly enforced hain."

    conf_level = (
        "CONFIRMED LIVE (100%)"
        if effective_cleartext
        else ("CONFIGURATION GAP (95%)" if interceptable else "ADVISORY / HARDENING TIP")
    )

    pdf_finding = {
        "severity": "Info" if sev == "Safe" else sev,
        "confidence_level": conf_level,
        "category": "MITM & SSL Pinning Audit",
        "title_en": f"MITM Downgrade & SSL Pinning Assessment ({host})",
        "title_hi": f"MITM Traffic Interception & SSL Pinning Audit ({host})",
        "exact_location": raw_u or apk_name or host,
        "exact_file_location": raw_u or f"{apk_name} -> AndroidManifest.xml / network_security_config.xml",
        "exact_entry_point": entry_pt[:180],
        "extracted_evidence": summary[:220],
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Public Wi-Fi hotspot ya Burp/mitmproxy CA ke zariye attacker SSL-strip ya unpinned API requests intercept karke headers aur routes map karta hai.",
        "safe_poc_command": f"curl -sI --max-time 8 'http://{host}' | head -n 8",
        "live_proof_preview": entry_pt[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": fix_patch,
        "fix_code": fix_patch,
        "developer_ready_patch": fix_patch,
    }

    return {
        "ok": True,
        "tool_id": "mitm_intercept_check",
        "title": "mitmproxy & SSL Pinning Simulator",
        "severity": sev,
        "confidence_level": conf_level,
        "target_url": raw_u or host,
        "resolved_ip": resolved_ip,
        "interceptable": interceptable,
        "risk_badge": risk_badge,
        "http_status": http_status,
        "http_redirects_to_https": http_redirects_to_https,
        "https_status": https_status,
        "hsts_active": hsts_active,
        "hsts_header": hsts_header or "(MISSING)",
        "uses_cleartext": effective_cleartext,
        "missing_pinning": effective_missing_pin,
        "tls_cert": tls_info,
        "pipeline_nodes": {
            "client_state": "Cleartext Enabled" if effective_cleartext else ("Unpinned TLS" if effective_missing_pin else "TLS Pinned"),
            "proxy_state": risk_badge,
            "server_state": f"TLS {tls_info.get('tls_version', 'HTTPS')} | HSTS={'LOCKED' if hsts_active else 'MISSING'}",
        },
        "mitm_command": mitm_command,
        "mitm_script": mitm_script,
        "summary": summary,
        "exact_entry_point": entry_pt,
        "exact_file_location": pdf_finding["exact_file_location"],
        "extracted_evidence": pdf_finding["extracted_evidence"],
        "how_to_secure_hinglish": how_sec,
        "fix_patch": fix_patch,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }
