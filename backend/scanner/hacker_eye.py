import base64
import json
import re
from urllib.parse import urljoin, urlparse
import httpx

from scanner.secrets_engine import (
    is_explicit_staging_url,
    is_ignored_framework_url,
    mask_secret,
    scan_text_for_secrets,
)
from scanner.web_auditor import is_public_target, normalize_url


HACKER_EYE_PATHS = [
    ("/.env", "Critical", "Environment Secrets File (.env)", "ENV Config & API Secrets"),
    ("/.git/config", "Critical", "Git Metadata Config (/.git/config)", "Source Code History Exposure"),
    ("/backup.zip", "Critical", "Compressed Site Archive (/backup.zip)", "Full Site Backup Downloadable"),
    ("/db.sql", "Critical", "SQL Database Dump (/db.sql)", "Database Schema/Rows Exposed"),
    ("/phpinfo.php", "High", "PHP Server Diagnostics (/phpinfo.php)", "Server Env & Extensions Exposed"),
    ("/swagger.json", "Medium", "OpenAPI Swagger Spec (/swagger.json)", "Full API Route Schema Public"),
    ("/api-docs", "Medium", "API Docs Interface (/api-docs)", "Internal Endpoint Directory Public"),
    ("/graphql", "Medium", "GraphQL Endpoint (/graphql)", "Check Introspection & Auth"),
    ("/admin", "High", "Admin Panel Route (/admin)", "Public Admin Route Reachable"),
    ("/dashboard", "High", "Dashboard Route (/dashboard)", "Verify Auth Lock on Dashboard"),
    ("/firebase.json", "Medium", "Firebase Hosting Config (/firebase.json)", "Hosting Rewrites & Rules Exposed"),
]

EXTRA_CLOUD_PATTERNS = [
    ("Supabase Project URL", r"https://[a-z0-9]{12,}\.supabase\.co", "High"),
    ("Supabase Service/Anon JWT Key", r"(?i)(?:supabase[_-]?(?:service|anon)?[_-]?key)\s*[:=]\s*['\"]([A-Za-z0-9._-]{24,})['\"]", "Critical"),
    ("AWS S3 Bucket Endpoint", r"https?://[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com", "Medium"),
    ("Internal Staging/Admin URL", r"https?://[a-zA-Z0-9.-]+(?::\d{2,5})?(?:/[^\s\"'<>]*)?", "Medium"),
    ("Firebase Config Object", r"apiKey\s*:\s*['\"]AIza[0-9A-Za-z\-_]{35}['\"]", "High"),
]


async def _safe_head_or_snippet(client: httpx.AsyncClient, url: str) -> tuple[int, str, dict]:
    """Read-only status, headers, and small text prefix without downloading large archives."""
    try:
        async with client.stream("GET", url) as resp:
            chunks = []
            total = 0
            async for chunk in resp.aiter_bytes():
                chunks.append(chunk)
                total += len(chunk)
                if total >= 16384:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="ignore")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status_code, raw, hdrs
    except Exception:
        return 0, "", {}


def _is_meaningful_open_door(path: str, status: int, snippet: str, content_type: str) -> bool:
    if status != 200:
        return False
    low = snippet.lower()
    if "<html" in low and ("<!doctype" in low or "<title>" in low):
        if path in ("/admin", "/dashboard", "/api-docs", "/graphql"):
            return "login" not in low and "sign in" not in low and "password" not in low
        return False
    if path == "/.env" and "=" in snippet:
        return True
    if path == "/.git/config" and "[core]" in low:
        return True
    if path == "/phpinfo.php" and "php version" in low:
        return True
    if path == "/firebase.json" and ("hosting" in low or "rewrites" in low or "rules" in low):
        return True
    if path == "/swagger.json" and ("openapi" in low or "swagger" in low or "paths" in low):
        return True
    if path in ("/backup.zip", "/db.sql"):
        is_zip = snippet.startswith("PK") or "zip" in content_type.lower()
        is_sql = any(tok in low for tok in ("create table", "insert into", "-- mysql", "pg_dump"))
        return is_zip or is_sql
    return len(snippet.strip()) > 12


async def crawl_deep_hacker_xray(
    target_url: str,
    auth_headers: dict[str, str] | None = None,
) -> dict:
    """Deep non-destructive Hacker-Eye crawl across HTML, JS bundles, source maps, and forgotten paths."""
    norm = normalize_url(target_url)
    ok, resolved_ip, err = is_public_target(norm)
    if not ok:
        raise ValueError(err or "Target host is blocked")

    headers = {"User-Agent": "KavachScan-Pro-HackerEye/3.3 (Authorized Security Audit)"}
    if auth_headers:
        for k, v in auth_headers.items():
            if k and v:
                headers[k] = v

    parsed_base = urlparse(norm)
    findings: list[dict] = []
    open_doors: list[dict] = []
    forgotten_keys: list[dict] = []
    attack_paths: list[dict] = []
    crawled_bundles: list[str] = []
    robots_hidden_paths: list[str] = []
    cloud_verifications: list[dict] = []
    discovered_jwts: list[str] = []
    discovered_resource_endpoints: list[str] = []
    supabase_urls: list[str] = []
    supabase_keys: list[str] = []
    s3_buckets: list[str] = []
    firebase_project_ids: list[str] = []
    rtdb_urls: list[str] = []

    def _collect_cloud_and_surface(text_blob: str):
        for jm in re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}", text_blob)[:8]:
            if jm not in discovered_jwts:
                discovered_jwts.append(jm)
        for rm in re.findall(r"(?:https?://[a-zA-Z0-9.-]+)?/(?:api/)?(?:users?|orders?|invoices?|accounts?|profiles?|items?|tickets?)/(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27})", text_blob)[:12]:
            full_ep = rm if rm.startswith("http") else urljoin(norm, rm)
            if full_ep not in discovered_resource_endpoints:
                discovered_resource_endpoints.append(full_ep)
        for su in re.findall(r"https://[a-z0-9]{10,}\.supabase\.co", text_blob)[:4]:
            if su not in supabase_urls:
                supabase_urls.append(su)
        for sk in re.findall(r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}", text_blob)[:4]:
            if sk not in supabase_keys:
                supabase_keys.append(sk)
        for s3u in re.findall(r"https?://[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com", text_blob)[:4]:
            if s3u not in s3_buckets:
                s3_buckets.append(s3u)
        for pid in re.findall(r"projectId\s*[:=]\s*['\"]([a-z0-9-]{6,40})['\"]", text_blob)[:4]:
            if pid not in firebase_project_ids:
                firebase_project_ids.append(pid)
        for rtu in re.findall(r"https://[a-z0-9-]+\.firebaseio\.com", text_blob)[:4]:
            if rtu not in rtdb_urls:
                rtdb_urls.append(rtu)

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(12.0, connect=6.0),
        follow_redirects=True,
        headers=headers,
    ) as client:
        # 1. Fetch Main HTML & Extract JS Bundles
        main_status, main_html, main_hdrs = await _safe_head_or_snippet(client, norm)
        if not main_status:
            # Fallback full bounded GET if stream returned empty HTML
            try:
                r_main = await client.get(norm)
                main_status = r_main.status_code
                main_html = r_main.text[:450000]
                main_hdrs = {k.lower(): v for k, v in r_main.headers.items()}
            except Exception:
                pass
        else:
            try:
                r_full = await client.get(norm)
                main_html = r_full.text[:450000]
                main_hdrs = {k.lower(): v for k, v in r_full.headers.items()}
            except Exception:
                pass

        # Scan Main HTML secrets
        if main_html:
            _collect_cloud_and_surface(main_html)
            html_secrets = scan_text_for_secrets(main_html, f"{parsed_base.netloc}/index.html")
            findings.extend(html_secrets)
            for s in html_secrets:
                forgotten_keys.append({
                    "category": s["title_en"],
                    "severity": s["severity"],
                    "file_location": s["exact_location"],
                    "snippet_masked": s.get("masked_preview", "****"),
                    "publicly_readable": True,
                    "fix_patch": s["remediation_code"],
                })

        # Discover script bundles (bounded to 8 same-origin/CDN JS assets)
        js_urls: list[str] = []
        if main_html:
            for src in re.findall(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', main_html, flags=re.I):
                full_js = urljoin(norm, src)
                if full_js not in js_urls:
                    js_urls.append(full_js)
                if len(js_urls) >= 8:
                    break

        # 2. Fetch robots.txt & sitemap.xml (disallowed / hidden route discovery)
        for meta_path in ("/robots.txt", "/sitemap.xml"):
            st, txt, _ = await _safe_head_or_snippet(client, urljoin(norm, meta_path))
            if st == 200 and txt:
                if meta_path == "/robots.txt":
                    for ln in txt.splitlines():
                        if ln.lower().startswith("disallow:"):
                            p = ln.split(":", 1)[1].strip()
                            if p and p not in ("/", "") and p not in robots_hidden_paths:
                                robots_hidden_paths.append(p[:80])
                else:
                    for loc_m in re.findall(r"<loc>(https?://[^<]+)</loc>", txt)[:15]:
                        p = urlparse(loc_m).path
                        if any(k in p.lower() for k in ("admin", "api", "internal", "stage", "dev", "debug")):
                            if p not in robots_hidden_paths:
                                robots_hidden_paths.append(p[:80])

        if robots_hidden_paths:
            preview_paths = ", ".join(robots_hidden_paths[:6])
            findings.append({
                "severity": "Info",
                "category": "Robots.txt / Sitemap Recon Micro-Leak",
                "title_en": f"Robots.txt / Sitemap Exposes {len(robots_hidden_paths)} Hidden Route Hint(s)",
                "title_hi": f"Robots.txt / Sitemap mein {len(robots_hidden_paths)} chhupe/internal paths ke hints mile",
                "exact_location": urljoin(norm, "/robots.txt"),
                "masked_preview": preview_paths[:100],
                "live_proof_preview": f"Disallowed/Hidden paths -> {preview_paths[:110]}",
                "attack_risk_en": "Attackers check /robots.txt and /sitemap.xml first to map non-indexed admin, staging, and API routes.",
                "attack_risk_hi": "Hackers sabse pehle robots.txt padhkar chhupaye gaye admin ya internal routes ki list nikalte hain.",
                "remediation_code": "# Do not list secret admin/internal paths in robots.txt; lock sensitive endpoints with server auth & IP rules.",
                "fix_code": "# Protect sensitive routes with auth instead of hiding them in robots.txt.",
            })

        # 3. Crawl JS bundles + probe .js.map Source Maps
        for js_url in js_urls:
            js_ok, _, _ = is_public_target(js_url)
            if not js_ok:
                continue
            try:
                rj = await client.get(js_url)
                if rj.status_code != 200:
                    continue
                bundle_name = urlparse(js_url).path.split("/")[-1] or js_url
                crawled_bundles.append(bundle_name)
                body = rj.text[:450000]
                _collect_cloud_and_surface(body)

                # Secrets Engine scan
                for s in scan_text_for_secrets(body, bundle_name):
                    findings.append(s)
                    forgotten_keys.append({
                        "category": s["title_en"],
                        "severity": s["severity"],
                        "file_location": s["exact_location"],
                        "snippet_masked": s.get("masked_preview", "****"),
                        "publicly_readable": True,
                        "fix_patch": s["remediation_code"],
                    })

                # Extra Cloud / Supabase / S3 / Staging patterns
                for idx, line in enumerate(body.splitlines(), start=1):
                    if len(line) > 5000:
                        continue
                    for cat_label, pat, sev in EXTRA_CLOUD_PATTERNS:
                        for m in re.finditer(pat, line):
                            val = m.group(1) if m.groups() else m.group(0)
                            if cat_label == "Internal Staging/Admin URL" and not is_explicit_staging_url(val):
                                continue
                            if is_ignored_framework_url(val):
                                continue
                            masked = mask_secret(val) if sev == "Critical" else val[:90]
                            key_entry = {
                                "category": cat_label,
                                "severity": sev,
                                "file_location": f"{bundle_name} (Line {idx})",
                                "snippet_masked": masked,
                                "publicly_readable": True,
                                "fix_patch": "# Move keys/staging URLs out of client bundles & restrict bucket/DB RLS policies.",
                            }
                            if not any(fk["file_location"] == key_entry["file_location"] and fk["category"] == cat_label for fk in forgotten_keys):
                                forgotten_keys.append(key_entry)
                                findings.append({
                                    "severity": sev,
                                    "category": "Cloud / JS Bundle Exposure",
                                    "title_en": f"{cat_label} in JS Bundle",
                                    "title_hi": f"{bundle_name} mein {cat_label} khula mila",
                                    "exact_location": f"{bundle_name} (Line {idx})",
                                    "exact_file_location": f"{bundle_name} (Line {idx})",
                                    "extracted_evidence": f"Extracted Match ({cat_label}): {masked}",
                                    "live_proof_preview": f"{bundle_name} Line {idx} -> {masked}",
                                    "attack_risk_en": f"Public bundle {bundle_name} line {idx} reveals {cat_label}: {masked}",
                                    "attack_risk_hi": f"Developer ne {bundle_name} ki line {idx} par {cat_label} ({masked}) public JS mein chhod diya hai.",
                                    "remediation_code": key_entry["fix_patch"],
                                })

                # Source map probe (.js.map)
                map_url = js_url.split("?")[0] + ".map"
                st_m, map_txt, _ = await _safe_head_or_snippet(client, map_url)
                if st_m == 200 and '"mappings"' in map_txt:
                    findings.append({
                        "severity": "High",
                        "category": "Source Map Exposure",
                        "title_en": f"Exposed JS Source Map ({bundle_name}.map)",
                        "title_hi": f"Source Code Map khula hai ({bundle_name}.map)",
                        "exact_location": map_url,
                        "attack_risk_en": "Exposed .js.map allows reading unminified frontend source architecture and hidden routes.",
                        "attack_risk_hi": "Exposed .js.map file se poora readable frontend source code aur hidden routes dikh sakte hain.",
                        "remediation_code": "# Block *.map in Nginx/CDN:\nlocation ~* \\.map$ { return 404; }",
                    })
                    open_doors.append({
                        "path": urlparse(map_url).path,
                        "url": map_url,
                        "status": 200,
                        "severity": "High",
                        "title": f"Source Map Public ({bundle_name}.map)",
                        "publicly_readable": True,
                    })
            except Exception:
                continue

        # 4. Forgotten Paths & Open Doors Probe (strictly bounded read-only status/snippet)
        for path, sev, title_en, desc_en in HACKER_EYE_PATHS:
            full = urljoin(norm, path)
            st, snip, hdrs = await _safe_head_or_snippet(client, full)
            is_open = _is_meaningful_open_door(path, st, snip, hdrs.get("content-type", ""))
            if is_open:
                open_doors.append({
                    "path": path,
                    "url": full,
                    "status": st,
                    "severity": sev,
                    "title": title_en,
                    "detail": desc_en,
                    "publicly_readable": True,
                })
                findings.append({
                    "severity": sev,
                    "category": "Exposed Sensitive Path",
                    "title_en": f"{title_en} (HTTP {st})",
                    "title_hi": f"Khula Rasta: {path} bina lock (HTTP {st}) khula mila",
                    "exact_location": full,
                    "attack_risk_en": f"{desc_en} returned HTTP {st} without authentication.",
                    "attack_risk_hi": f"Bina login ke {path} par HTTP {st} response aa raha hai — {desc_en}.",
                    "remediation_code": f"# Block public access on {path}:\nlocation = {path} {{ deny all; return 403; }}",
                })

        # 5. Live Cloud Storage & Database Public-Access Verifier (Firebase, Firestore, Supabase, S3)
        for fb_url in rtdb_urls:
            st_fb, fb_body, _ = await _safe_head_or_snippet(client, f"{fb_url}/.json?shallow=true")
            pub_open = st_fb == 200 and "permission_denied" not in fb_body.lower()
            cloud_verifications.append({
                "provider": "Firebase Realtime DB",
                "endpoint": fb_url,
                "status": st_fb,
                "publicly_accessible": pub_open,
                "detail": "PUBLIC .read=true EXPOSED" if pub_open else f"Locked / Denied (HTTP {st_fb or 'N/A'})",
            })
            if pub_open:
                open_doors.append({
                    "path": "/.json?shallow=true",
                    "url": fb_url,
                    "status": 200,
                    "severity": "Critical",
                    "title": "Publicly Readable Firebase RTDB",
                    "detail": "Firebase database rules allow unauthenticated .read access",
                    "publicly_readable": True,
                })
                findings.append({
                    "severity": "Critical",
                    "category": "Open Cloud Database",
                    "title_en": f"Publicly Readable Firebase RTDB ({fb_url})",
                    "title_hi": f"Firebase Database bina login ke public read ho raha hai ({fb_url})",
                    "exact_location": f"{fb_url}/.json?shallow=true",
                    "remediation_code": '{ "rules": { ".read": "auth != null", ".write": "auth != null" } }',
                })

        for pid in firebase_project_ids:
            fs_url = f"https://firestore.googleapis.com/v1/projects/{pid}/databases/(default)/documents"
            st_fs, fs_body, _ = await _safe_head_or_snippet(client, fs_url)
            pub_fs = st_fs == 200 and '"documents"' in fs_body
            cloud_verifications.append({
                "provider": "Google Cloud Firestore",
                "endpoint": f"projects/{pid}",
                "status": st_fs,
                "publicly_accessible": pub_fs,
                "detail": "Firestore Root Collections Public (200)" if pub_fs else f"Protected (HTTP {st_fs or 'N/A'})",
            })
            if pub_fs:
                findings.append({
                    "severity": "Critical",
                    "category": "Open Cloud Database",
                    "title_en": f"Firestore Database Publicly Readable (Project: {pid})",
                    "title_hi": f"Firestore database rules open hain (Project: {pid})",
                    "exact_location": fs_url,
                    "remediation_code": "allow read, write: if request.auth != null && request.auth.uid == userId;",
                })

        for sb_url in supabase_urls:
            sb_headers = dict(headers)
            if supabase_keys:
                sb_headers["apikey"] = supabase_keys[0]
                sb_headers["Authorization"] = f"Bearer {supabase_keys[0]}"
            try:
                r_sb = await client.get(f"{sb_url}/rest/v1/", headers=sb_headers)
                pub_sb = r_sb.status_code == 200 and '"paths"' in r_sb.text[:4000]
                tables = []
                if pub_sb:
                    try:
                        tables = [k.lstrip("/") for k in (json.loads(r_sb.text).get("paths") or {}).keys() if k != "/"][:6]
                    except Exception:
                        pass
                cloud_verifications.append({
                    "provider": "Supabase REST Schema",
                    "endpoint": sb_url,
                    "status": r_sb.status_code,
                    "publicly_accessible": pub_sb and bool(tables),
                    "detail": f"Exposed REST tables: {', '.join(tables)}" if tables else f"HTTP {r_sb.status_code}",
                })
                if pub_sb and tables:
                    findings.append({
                        "severity": "High",
                        "category": "Open Cloud Database",
                        "title_en": f"Supabase REST Schema Exposed Tables ({', '.join(tables[:3])})",
                        "title_hi": f"Supabase REST API par tables ({', '.join(tables[:3])}) public schema mein dikh rahe hain",
                        "exact_location": f"{sb_url}/rest/v1/",
                        "remediation_code": "ALTER TABLE your_table ENABLE ROW LEVEL SECURITY;",
                    })
            except Exception:
                pass

        for s3u in s3_buckets:
            st_s3, s3_body, _ = await _safe_head_or_snippet(client, f"{s3u}/?max-keys=3")
            pub_s3 = st_s3 == 200 and "<ListBucketResult" in s3_body
            cloud_verifications.append({
                "provider": "AWS S3 Bucket",
                "endpoint": s3u,
                "status": st_s3,
                "publicly_accessible": pub_s3,
                "detail": "PUBLIC LISTING ENABLED (ListBucketResult 200)" if pub_s3 else f"Protected (HTTP {st_s3 or 'N/A'})",
            })
            if pub_s3:
                open_doors.append({
                    "path": "/?max-keys=3",
                    "url": s3u,
                    "status": 200,
                    "severity": "High",
                    "title": "Publicly Listable AWS S3 Bucket",
                    "detail": "S3 bucket allows anonymous ListBucket XML enumeration",
                    "publicly_readable": True,
                })
                findings.append({
                    "severity": "High",
                    "category": "Open Cloud Storage",
                    "title_en": f"AWS S3 Public Bucket Listing Enabled ({s3u})",
                    "title_hi": f"AWS S3 Bucket ({s3u}) bina auth ke list ho raha hai",
                    "exact_location": s3u,
                    "remediation_code": "# Enable S3 'Block all public access' & remove anonymous s3:ListBucket policy",
                })

    # Lazy import avoids circular dependency with auto_deep_engine top-level import
    from scanner.auto_deep_engine import enrich_findings_and_report, fingerprint_tech_stack

    stack_info = fingerprint_tech_stack(main_hdrs, main_html, norm, [])
    findings, _ = enrich_findings_and_report(norm, findings, stack_info, is_apk=False)

    # 6. Build Interactive Hinglish Step-by-Step Attack Path Cards (Safe Read-Only PoC Proof)
    for idx, f in enumerate(findings[:12], start=1):
        loc = f.get("exact_location", norm)
        sev = f.get("severity", "Medium")
        title_hi = f.get("title_hi") or f.get("title_en") or "Security Misconfiguration"
        attack_paths.append({
            "step_id": idx,
            "severity": sev,
            "title_hi": title_hi,
            "title_en": f.get("title_en", ""),
            "exact_mistake_hi": f"Developer ne {loc} par security lock / environment isolation miss kar diya hai.",
            "file_location": loc,
            "read_only_poc_request": f.get("safe_poc_command") or f"GET {loc if loc.startswith('http') else norm} (Read-Only Status & Header Check)",
            "exact_entry_point": f.get("exact_entry_point", loc),
            "how_to_secure_hinglish": f.get("how_to_secure_hinglish", ""),
            "safe_poc_command": f.get("safe_poc_command", ""),
            "live_proof_preview": f.get("live_proof_preview", ""),
            "hacker_usage_hinglish": f.get("hacker_usage_hinglish", ""),
            "live_proof_status": "Verified Exposed (Read-Only Check)" if any(d["url"] in str(loc) for d in open_doors) else "Confirmed in Scanned Artifact/Response",
            "walkthrough_steps_hi": [
                f"1. Exact Jagah: {loc}",
                f"2. Kyun Khula Hai: {f.get('attack_risk_hi') or f.get('attack_risk_en')}",
                "3. Safe Verification: Read-only status/content signature check se issue confirm hua.",
            ],
            "fix_patch": f.get("remediation_code") or "# Apply server JWT middleware + remove public exposure.",
        })

    # Scoring aligned with calculate_score weights (Info = 0 penalty)
    weights = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}
    penalty = sum(weights.get(str(f.get("severity", "Low")), 3) for f in findings)
    score = max(0, min(100, 100 - penalty))

    door_names = ", ".join(d["path"] for d in open_doors[:3]) if open_doors else "koi sensitive admin/backup file open nahi"
    key_count = len(forgotten_keys)
    voice_hi = (
        f"Bhai, {parsed_base.netloc} ka Hacker-Eye Deep X-Ray complete ho gaya hai. Security score {score}/100 aaya hai. "
        f"Open doors check mein {len(open_doors)} khule raste ({door_names}) aur JS/HTML bundles mein {key_count} chhoti/chhupi keys ya cloud configs mile hain. "
        + (f"Sabse pehla bada risk hai {findings[0].get('title_hi') or findings[0].get('title_en')}. Attack-Path simulator mein step-by-step fix patch dekh sakte ho!" if findings else "Koi khula route ya hardcoded key nahi mili, site ka surface strong hai!")
    )

    return {
        "ok": True,
        "target_name": norm,
        "resolved_ip": resolved_ip,
        "security_score": score,
        "findings": findings,
        "open_doors": open_doors,
        "forgotten_keys": forgotten_keys,
        "attack_paths": attack_paths,
        "crawled_bundles": crawled_bundles,
        "robots_hidden_paths": robots_hidden_paths,
        "cloud_verifications": cloud_verifications,
        "discovered_jwts": [mask_secret(j) for j in discovered_jwts],
        "discovered_jwt_tokens": discovered_jwts[:5],
        "discovered_resource_endpoints": discovered_resource_endpoints,
        "voice_narration_hi": voice_hi,
    }


async def verify_developer_patch_live(target_url: str) -> dict:
    """Strictly read-only live re-verification for Developer Verify Links (/verify/{token})."""
    norm = normalize_url(target_url)
    ok, ip, err = is_public_target(norm)
    if not ok:
        return {"ok": False, "verified": False, "verdict": err or "Invalid host", "checks": []}

    checks: list[dict] = []
    failed = 0
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=5.0),
        follow_redirects=True,
        headers={"User-Agent": "KavachScan-LivePatchVerifier/3.3"},
    ) as client:
        st, _, hdrs = await _safe_head_or_snippet(client, norm)
        checks.append({
            "name": "Target Reachability & HTTPS",
            "passed": norm.startswith("https://") and st in (200, 301, 302, 401, 403),
            "detail": f"HTTPS={'Yes' if norm.startswith('https://') else 'No'} (HTTP {st})",
        })
        for h_key, label in (
            ("strict-transport-security", "HSTS Header Enabled"),
            ("content-security-policy", "Content-Security-Policy (CSP)"),
            ("x-frame-options", "X-Frame-Options Clickjacking Lock"),
            ("x-content-type-options", "X-Content-Type-Options: nosniff"),
        ):
            present = h_key in hdrs
            if not present:
                failed += 1
            checks.append({
                "name": label,
                "passed": present,
                "detail": hdrs.get(h_key, "Missing")[:80] if present else "Header Missing",
            })

        for sens in ("/.env", "/.git/config", "/phpinfo.php"):
            sst, sbody, _ = await _safe_head_or_snippet(client, urljoin(norm, sens))
            exposed = _is_meaningful_open_door(sens, sst, sbody, "")
            if exposed:
                failed += 1
            checks.append({
                "name": f"Sensitive Route Locked ({sens})",
                "passed": not exposed,
                "detail": "EXPOSED (HTTP 200)" if exposed else f"Locked / Not Public (HTTP {sst or 'N/A'})",
            })

    verified = failed == 0
    return {
        "ok": True,
        "verified": verified,
        "target_url": norm,
        "resolved_ip": ip,
        "verdict": "PATCH VERIFIED & LOCKED ✅" if verified else f"{failed} Security Hardening Check(s) Still Pending ⚠️",
        "checks": checks,
    }



def _b64url_decode_json(segment: str) -> dict:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    return json.loads(raw.decode("utf-8", errors="ignore"))


def analyze_jwt_xray(token: str) -> dict:
    """Inspect a Bearer JWT structurally for alg:none, missing exp, empty sig, and privilege claims."""
    clean = token.strip()
    if clean.lower().startswith("bearer "):
        clean = clean[7:].strip()

    parts = clean.split(".")
    if len(parts) < 2:
        return {
            "ok": False,
            "error": "Invalid JWT format (expected header.payload.signature)",
            "risks": [],
        }

    try:
        header = _b64url_decode_json(parts[0])
        payload = _b64url_decode_json(parts[1])
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Failed to decode Base64URL JWT segments: {exc}",
            "risks": [],
        }

    sig = parts[2] if len(parts) > 2 else ""
    alg = str(header.get("alg", ""))
    risks: list[dict] = []

    if alg.lower() == "none" or not alg:
        risks.append({
            "severity": "Critical",
            "title": "JWT Uses Unverified alg:none",
            "detail_hi": "Header mein alg='none' hai — attacker signature verify bypass karke payload badal sakta hai risk.",
            "fix_code": "jwt.decode(token, SECRET, algorithms=['HS256'])",
        })
    if len(sig) < 8:
        risks.append({
            "severity": "Critical",
            "title": "Empty or Truncated JWT Signature Segment",
            "detail_hi": "Token ke 3rd segment (signature) missing ya bahut chhota hai.",
            "fix_code": "Always require valid cryptographic HMAC/RSA signature on backend.",
        })
    if "exp" not in payload:
        risks.append({
            "severity": "High",
            "title": "Missing Expiry Claim (exp)",
            "detail_hi": "Token mein 'exp' claim nahi hai — leak hone par token hamesha valid reh sakta hai.",
            "fix_code": "jwt.decode(token, SECRET, algorithms=['HS256'], options={'require': ['exp', 'sub']})",
        })

    priv_keys = [k for k in ("role", "is_admin", "admin", "superuser", "scope", "permissions") if k in payload]
    if priv_keys:
        joined_pk = ", ".join(priv_keys)
        risks.append({
            "severity": "Medium",
            "title": f"Privilege Claims Embedded in Client JWT ({joined_pk})",
            "detail_hi": f"JWT payload mein privilege flags ({joined_pk}) hain — ensure server verifies signature & re-checks DB role.",
            "fix_code": "user = db.get_user(payload['sub']); if user.role != 'ADMIN': raise HTTPException(403)",
        })

    if alg.upper().startswith("HS"):
        risks.append({
            "severity": "Low",
            "title": f"Symmetric HMAC Signing ({alg})",
            "detail_hi": "HS256/HS512 mein kamzor secret (e.g. short dictionary password) kabhi mat rakhein; >= 32-byte CSPRNG secret ya RS256 use karein.",
            "fix_code": "SECRET_KEY = os.environ['JWT_SECRET_256BIT']  # >= 32 random bytes",
        })

    sev_top = "Critical" if any(r["severity"] == "Critical" for r in risks) else (
        "High" if any(r["severity"] == "High" for r in risks) else "Low"
    )
    voice_hi = (
        f"Bhai JWT X-Ray analysis complete hai: Algorithm {alg or 'Missing'} mila aur {len(risks)} security points flag hue hain. "
        + (risks[0]["detail_hi"] if risks else "Token structure clean lag raha hai, bas backend signature lock verify rakho.")
    )

    return {
        "ok": True,
        "header": header,
        "payload": payload,
        "algorithm": alg or "NONE",
        "signature_present": len(sig) >= 8,
        "highest_severity": sev_top,
        "risks": risks,
        "fix_patch": (
            "import os, jwt\n"
            "payload = jwt.decode(\n"
            "    token,\n"
            "    os.environ['JWT_SECRET_KEY'],\n"
            "    algorithms=['HS256'],\n"
            "    options={'require': ['exp', 'sub']},\n"
            ")"
        ),
        "voice_narration_hi": voice_hi,
    }


async def probe_idor_access_control(
    target_url: str,
    auth_headers: dict[str, str] | None = None,
    candidate_endpoints: list[str] | None = None,
) -> dict:
    """Safe read-only Broken Object Level Authorization (IDOR) boundary status check."""
    norm = normalize_url(target_url)
    ok, _, err = is_public_target(norm)
    if not ok:
        raise ValueError(err or "Target host is blocked")

    endpoints: list[str] = []
    if re.search(r"/(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27})(?:$|[/?])|[?&](?:id|user_id|order_id|account_id)=\d+", norm):
        endpoints.append(norm)
    for ep in (candidate_endpoints or []):
        full = normalize_url(ep) if ep.startswith("http") else urljoin(norm, ep)
        if full not in endpoints:
            endpoints.append(full)
        if len(endpoints) >= 8:
            break

    if not endpoints:
        parsed = urlparse(norm)
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        for fallback_path in ("/api/v1/users/1", "/api/users/1", "/api/orders/1"):
            endpoints.append(base_origin + fallback_path)

    hdrs_auth = {"User-Agent": "KavachScan-IDOR-Audit/3.4"}
    if auth_headers:
        for k, v in auth_headers.items():
            if k and v:
                hdrs_auth[k] = v

    hdrs_no_auth = {"User-Agent": "KavachScan-IDOR-Audit/3.4"}
    probed_results: list[dict] = []
    vulnerable_count = 0

    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0, connect=5.0), follow_redirects=False) as client:
        for ep in endpoints[:6]:
            ep_ok, _, _ = is_public_target(ep)
            if not ep_ok:
                continue
            try:
                r_unauth = await client.get(ep, headers=hdrs_no_auth)
                body_trim = r_unauth.text.strip()[:256]
                looks_like_data = body_trim.startswith(("{", "[")) and "error" not in body_trim.lower()[:60]
                is_open_unauth = r_unauth.status_code == 200 and looks_like_data

                auth_st = None
                if auth_headers:
                    r_auth = await client.get(ep, headers=hdrs_auth)
                    auth_st = r_auth.status_code

                if is_open_unauth:
                    vulnerable_count += 1
                probed_results.append({
                    "endpoint": ep,
                    "unauth_status": r_unauth.status_code,
                    "auth_status": auth_st,
                    "broken_access_control": is_open_unauth,
                    "cache_control": r_unauth.headers.get("cache-control", "Missing"),
                    "verdict": (
                        "OPEN WITHOUT AUTH (HTTP 200 JSON) — IDOR / BOLA Risk!"
                        if is_open_unauth
                        else f"Auth Boundary Active (HTTP {r_unauth.status_code})"
                    ),
                })
            except Exception as exc:
                probed_results.append({
                    "endpoint": ep,
                    "unauth_status": 0,
                    "broken_access_control": False,
                    "verdict": f"Unreachable ({str(exc)[:60]})",
                })

    voice_hi = (
        f"Bhai {len(probed_results)} resource endpoints par IDOR access-control check complete hua. "
        + (
            f"Chetavni! {vulnerable_count} endpoint bina login/token ke HTTP 200 JSON response de rahe hain — server par owner_id == token.sub check turant lagao!"
            if vulnerable_count > 0
            else "Tested endpoints par unauthenticated 200 JSON leak nahi mila; fir bhi object-level ownership guard verify rakho."
        )
    )

    return {
        "ok": True,
        "target_url": norm,
        "tested_count": len(probed_results),
        "vulnerable_count": vulnerable_count,
        "results": probed_results,
        "fix_patch": (
            "# Server-Side Object Ownership (Anti-IDOR) Lock\n"
            "@app.get('/api/orders/{order_id}')\n"
            "def get_order(order_id: int, user=Depends(require_jwt)):\n"
            "    row = db.fetch_order(order_id)\n"
            "    if not row or (row.owner_id != user['sub'] and user['role'] != 'ADMIN'):\n"
            "        raise HTTPException(status_code=403, detail='Access Denied (IDOR Blocked)')\n"
            "    return row"
        ),
        "voice_narration_hi": voice_hi,
    }


DANGLING_CNAME_FINGERPRINTS = {
    "s3.amazonaws.com": "NoSuchBucket",
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "vercel-dns.com": "DEPLOYMENT_NOT_FOUND",
    "netlify.app": "Not Found - Request ID:",
    "azurewebsites.net": "Error 404 - Web app not found",
}


async def hunt_subdomains_takeover(target_url: str) -> dict:
    """Enumerate dev/staging/portal subdomains via DoH + CT logs and flag dangling CNAME / staging exposures."""
    norm = normalize_url(target_url)
    ok, _, err = is_public_target(norm)
    if not ok:
        raise ValueError(err or "Target host is blocked")

    hostname = (urlparse(norm).hostname or "").lower().lstrip("www.")
    parts = hostname.split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else hostname

    prefixes = ["dev", "staging", "test", "beta", "api-dev", "old", "portal", "admin-dev"]
    candidates = [f"{p}.{root_domain}" for p in prefixes]

    async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=4.0), follow_redirects=False) as client:
        # Passive Certificate Transparency enumeration (crt.sh)
        try:
            r_ct = await client.get(f"https://crt.sh/?q=%25.{root_domain}&output=json")
            if r_ct.status_code == 200:
                ct_rows = json.loads(r_ct.text[:250_000])
                for row in ct_rows[:30]:
                    nv = str(row.get("name_value") or "").splitlines()
                    for sub in nv:
                        s_clean = sub.strip().lower().lstrip("*.")
                        if s_clean.endswith(root_domain) and s_clean != root_domain and s_clean not in candidates:
                            candidates.append(s_clean)
                        if len(candidates) >= 14:
                            break
        except Exception:
            pass

        subdomains_found: list[dict] = []
        takeover_risks: list[dict] = []
        unprotected_staging: list[dict] = []

        for sub in candidates[:12]:
            cname_target = ""
            try:
                r_dns = await client.get(f"https://dns.google/resolve?name={sub}&type=CNAME")
                if r_dns.status_code == 200:
                    ans_list = r_dns.json().get("Answer") or []
                    for a in ans_list:
                        if a.get("type") == 5:
                            cname_target = str(a.get("data", "")).rstrip(".").lower()
                            break
            except Exception:
                pass

            sub_url = f"https://{sub}"
            sub_ok, sub_ip, _ = is_public_target(sub_url)
            if not sub_ok and not cname_target:
                continue

            http_status = 0
            snippet = ""
            if sub_ok:
                http_status, snippet, _ = await _safe_head_or_snippet(client, sub_url)
                if not http_status:
                    http_status, snippet, _ = await _safe_head_or_snippet(client, f"http://{sub}")

            dangling = False
            matched_cloud = ""
            if cname_target:
                for cloud_host, sig in DANGLING_CNAME_FINGERPRINTS.items():
                    if cloud_host in cname_target and (sig.lower() in snippet.lower() or http_status == 404):
                        dangling = True
                        matched_cloud = cloud_host
                        break

            is_staging_open = (
                http_status == 200
                and any(k in sub for k in ("dev", "staging", "test", "beta", "old", "portal", "admin"))
            )

            entry = {
                "subdomain": sub,
                "ip": sub_ip or "Unresolved",
                "cname": cname_target or "Direct A/AAAA",
                "http_status": http_status,
                "dangling_cname": dangling,
                "open_staging": is_staging_open,
            }
            subdomains_found.append(entry)
            if dangling:
                takeover_risks.append({
                    "subdomain": sub,
                    "cname": cname_target,
                    "provider": matched_cloud,
                    "severity": "Critical",
                    "fix_code": f"Delete dangling DNS CNAME record '{sub} -> {cname_target}' immediately.",
                })
            if is_staging_open:
                unprotected_staging.append({
                    "subdomain": sub,
                    "url": sub_url,
                    "status": http_status,
                    "severity": "High",
                    "fix_code": "Put staging/dev portals behind IP allowlist, VPN, or Basic/Zero-Trust Auth.",
                })

    voice_hi = (
        f"Bhai {root_domain} par Subdomain Takeover & Staging Hunter complete hua: {len(subdomains_found)} environments mile. "
        f"{len(takeover_risks)} dangling CNAME takeover risks aur {len(unprotected_staging)} open staging portals detect hue hain!"
    )

    return {
        "ok": True,
        "root_domain": root_domain,
        "subdomains_found": subdomains_found,
        "takeover_risks": takeover_risks,
        "unprotected_staging": unprotected_staging,
        "voice_narration_hi": voice_hi,
    }
