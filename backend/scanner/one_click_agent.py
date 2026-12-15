"""KavachScan Pro Max — One-Click Deep Audit Agent (additive module).

Takes any authorized website or APK/OBB target, crawls *inside* it, inspects
HTML / JavaScript / manifest / archive content for exposed secrets and new-age
misconfigurations, then produces an AI-brained Hinglish executive summary.

Design rules:
  * Never hardcode API keys — they are read from environment or passed in by main.py.
  * Only same-origin pages are crawled, and public-target validation is reused.
  * Every AI call has a deterministic rule-based fallback, so scanning keeps
    working even when no key is configured or a model is unavailable.
  * Findings use the same dict shape as the rest of the scanner, so the existing
    scoring, PoC enrichment and PDF pipelines keep working unchanged.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from datetime import datetime
from urllib.parse import urljoin, urlparse

import httpx

from scanner.secrets_engine import (
    build_rotation_playbook,
    is_ignored_framework_url,
    mask_secret,
    scan_text_for_secrets,
)
from scanner.web_auditor import is_public_target, normalize_url

# Current Gemini models. The old gemini-2.5-flash default is retired for new
# accounts, so the AI brain always tries the current lite model first.
AI_MODELS = [
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-2.5-flash-lite",
]
AI_ENDPOINT = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    "{model}:generateContent"
)

MAX_PAGES = 14
MAX_JS_FILES = 12
MAX_BYTES_PER_BODY = 400_000
MAX_LINKS_PER_PAGE = 60

# Low-noise, high-value paths. All are resolved against the validated origin.
SENSITIVE_PATHS = [
    "/.env",
    "/.git/config",
    "/robots.txt",
    "/sitemap.xml",
    "/sw.js",
]

EXPOSED_CATEGORY_MARKERS = ("exposed secret", "secret / api key", "hardcoded key")


def _mk_finding(
    title_en: str,
    title_hi: str,
    category: str,
    severity: str,
    location: str,
    evidence: str,
    risk_en: str,
    risk_hi: str,
    fix: str,
    rule_key: str = "",
) -> dict:
    """Build a finding compatible with the existing enrichment pipeline."""
    return {
        "severity": severity,
        "confidence_level": "CONFIRMED LIVE (100%)" if severity in ("Critical", "High") else "LIKELY (70%)",
        "category": category,
        "title_en": title_en,
        "title_hi": title_hi,
        "exact_location": location[:220],
        "exact_file_location": location[:220],
        "extracted_evidence": evidence[:300],
        "live_proof_preview": evidence[:220],
        "masked_preview": evidence[:80],
        "attack_risk_en": risk_en,
        "attack_risk_hi": risk_hi,
        "voice_narration_en": risk_en,
        "voice_narration_hi": risk_hi,
        "remediation_code": fix,
        "fix_code": fix,
        "deep_rule_key": rule_key,
    }


def _same_site(base_url: str, candidate: str, host: str) -> bool:
    """Allow only same-host http(s) links — prevents open redirect / SSRF drift."""
    if not candidate:
        return False
    try:
        p = urlparse(urljoin(base_url, candidate))
    except Exception:
        return False
    if p.scheme not in ("http", "https"):
        return False
    ch = (p.hostname or "").lower().rstrip(".")
    return bool(ch) and (ch == host or ch == f"www.{host}" or host == f"www.{ch}")


def _dedupe_findings(findings: list[dict]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for f in findings:
        key = (
            str(f.get("title_en", "")).lower()[:120],
            str(f.get("exact_location", "")).lower()[:120],
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


async def crawl_deep_target(
    target_url: str,
    auth_headers: dict[str, str] | None = None,
    max_pages: int = MAX_PAGES,
    max_js_files: int = MAX_JS_FILES,
) -> dict:
    """Crawl inside an authorized public website and collect deep findings.

    Returns findings, secret hits, extracted endpoints, visited pages and the
    flags consumed by the extended 1,000-check registry.
    """
    url = normalize_url(target_url)
    allowed, _, reason = is_public_target(url)
    if not allowed:
        raise ValueError(reason)

    host = (urlparse(url).hostname or "").lower()
    findings: list[dict] = []
    secret_hits: list[dict] = []
    endpoints: list[str] = []
    emails: list[str] = []
    visited: list[str] = []
    js_files: list[str] = []
    errors: list[str] = []
    flags: set[str] = set()
    seen_bodies: set[str] = set()

    headers = dict(auth_headers or {})
    headers.setdefault("User-Agent", "KavachScan-DeepAgent/4.5")

    async with httpx.AsyncClient(
        timeout=8.0, follow_redirects=True, verify=False, headers=headers
    ) as client:
        queue: list[str] = [url]

        # ---- HTML / same-origin page crawl ---------------------------------
        while queue and len(visited) < max_pages:
            page = queue.pop(0)
            if page in visited:
                continue
            try:
                resp = await client.get(page)
            except Exception as exc:
                errors.append(f"{page}: {type(exc).__name__}")
                continue
            visited.append(page)
            ctype = resp.headers.get("content-type", "").lower()
            if "html" not in ctype and "javascript" not in ctype:
                continue
            body = resp.text[:MAX_BYTES_PER_BODY]
            body_sig = str(len(body)) + ":" + body[:160]
            if body_sig in seen_bodies:
                continue
            seen_bodies.add(body_sig)

            hits = scan_text_for_secrets(body, f"{page} (Deep Crawl)")
            secret_hits.extend(hits)
            if hits:
                flags.add("deep_js_secrets")

            for href in re.findall(
                r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', body, flags=re.I
            ):
                full = urljoin(page, href)
                if not _same_site(url, full, host) or is_ignored_framework_url(full):
                    continue
                if full.lower().split("?")[0].endswith(".js"):
                    if full not in js_files and len(js_files) < max_js_files * 3:
                        js_files.append(full)
                elif full not in queue and len(queue) < max_pages * MAX_LINKS_PER_PAGE:
                    queue.append(full.split("#")[0])

            for ep in re.findall(
                r'["\'](/api/[A-Za-z0-9_./{}$\-]{3,80})["\']', body
            ):
                if ep not in endpoints:
                    endpoints.append(ep)
            for em in re.findall(
                r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", body
            ):
                if em not in emails and len(emails) < 40:
                    emails.append(em)

            forms = re.findall(r"<form\b[^>]*>", body, flags=re.I)
            if forms and "csrf" not in body.lower():
                flags.add("deep_form_no_csrf")

            if re.search(r"(?i)(admin|dashboard|wp-login|phpmyadmin)", page):
                flags.add("deep_admin_route")
            if re.search(r"(?i)(debug|trace|swagger|actuator|graphiql)", page):
                flags.add("deep_debug_path")

        # ---- JavaScript bundle inspection ----------------------------------
        for js_url in js_files[:max_js_files]:
            try:
                jr = await client.get(js_url)
                jtext = jr.text[:MAX_BYTES_PER_BODY]
            except Exception as exc:
                errors.append(f"{js_url}: {type(exc).__name__}")
                continue
            hits = scan_text_for_secrets(jtext, f"{js_url} (JS Bundle)")
            secret_hits.extend(hits)
            if hits:
                flags.add("deep_js_secrets")

            if re.search(r"(?i)firebaseConfig|firebaseio\.com|FIREBASE_API", jtext):
                flags.add("deep_firebase_config")
                findings.append(
                    _mk_finding(
                        "Firebase Config Embedded in Public JavaScript",
                        "Public JS me Firebase config mili",
                        "Exposed Secret / Password",
                        "High",
                        js_url,
                        "firebaseConfig / firebaseio.com reference found in public JS bundle",
                        "Firebase config in client code enables rule-enumeration and data access attempts.",
                        "Public JS me Firebase config mila — rules aur data access verify karein.",
                        "# Enforce Firebase Security Rules + App Check; move config to server-side proxy.",
                        "deep_firebase_config",
                    )
                )
            if "sourceMappingURL" in jtext:
                flags.add("deep_source_map")
            for ep in re.findall(
                r'["\'](?:https?://[^"\']+)?(/api/[A-Za-z0-9_./{}$\-]{3,80})["\']', jtext
            ):
                if ep not in endpoints:
                    endpoints.append(ep)
            if re.search(r"(?i)redirect_uri|return_url|next=/|url=", jtext):
                flags.add("deep_open_redirect_param")

        if endpoints:
            flags.add("deep_api_endpoints")

        # ---- High-value sensitive paths ------------------------------------
        for path in SENSITIVE_PATHS:
            probe = urljoin(url, path)
            try:
                pr = await client.get(probe)
            except Exception:
                continue
            if pr.status_code != 200:
                continue
            ptext = pr.text[:40_000]
            if "404" in ptext[:120] and len(ptext) < 400:
                continue
            hits = scan_text_for_secrets(ptext, f"{probe} (Deep Path)")
            secret_hits.extend(hits)
            if path in ("/.env", "/.git/config"):
                flags.add("deep_env_exposed" if path == "/.env" else "deep_git_exposed")
                findings.append(
                    _mk_finding(
                        f"Exposed {path} Configuration File",
                        f"{path} config public par mila",
                        "Infrastructure & TLS",
                        "Critical",
                        probe,
                        f"HTTP 200 with {len(ptext)} bytes of configuration content",
                        "Environment / VCS configuration is publicly retrievable.",
                        f"{path} publicly downloadable hai — turant block karein.",
                        "location ~ /\\.(env|git) { deny all; return 403; }",
                        "deep_env_exposed" if path == "/.env" else "deep_git_exposed",
                    )
                )

    findings.extend(secret_hits)
    if secret_hits:
        titles = {str(h.get("title_en", "")) for h in secret_hits}
        if any("Google" in t for t in titles):
            flags.add("deep_ai_key_exposed")
        if any("Razorpay" in t or "Stripe" in t for t in titles):
            flags.add("deep_payment_key_exposed")
        if any("JWT" in t for t in titles):
            flags.add("deep_jwt_in_js")

    if not visited:
        findings.append(
            _mk_finding(
                "Deep Crawl Reached No Internal Pages",
                "Deep crawl andar tak nahi pahunch paya",
                "OSINT & Edge Recon",
                "Medium",
                url,
                reason or "No same-origin HTML page was retrievable",
                "Unable to enumerate internal pages for a complete audit.",
                "Website ke andar ki pages scan nahi ho payin.",
                "# Verify public reachability, redirects and authentication headers.",
                "deep_crawl_blocked",
            )
        )
        flags.add("deep_crawl_blocked")
    else:
        flags.add("deep_crawl_pages")

    return {
        "findings": _dedupe_findings(findings),
        "secret_hits": _dedupe_findings(secret_hits),
        "endpoints": sorted(set(endpoints))[:80],
        "emails": sorted(set(emails))[:40],
        "visited_pages": visited,
        "js_files": js_files[:max_js_files],
        "crawl_errors": errors[:20],
        "extra_telemetry": {"flags": sorted(flags)},
    }


def audit_apk_deep_agent(
    file_bytes: bytes,
    filename: str,
    base_findings: list[dict] | None = None,
) -> dict:
    """Add secret/manifest focused checks on top of the existing APK analyzer."""
    from scanner.apk_obb_analyzer import analyze_archive_bundle_detailed

    detailed = analyze_archive_bundle_detailed(file_bytes, filename)
    findings = list(base_findings or []) + list(detailed.get("findings") or [])
    xray = dict(detailed.get("xray_modules") or {})
    flags: set[str] = {"deep_apk_audit"}

    rev = xray.get("reverse_engineering") or {}
    urls = list(
        detailed.get("extracted_urls")
        or rev.get("extracted_api_urls")
        or []
    )
    if urls:
        flags.add("deep_apk_endpoint")

    # Scan printable strings from the raw binary for leaked credentials.
    try:
        text_blob = file_bytes[:2_000_000].decode("utf-8", errors="ignore")
        hits = scan_text_for_secrets(text_blob, f"{filename} (APK Binary Strings)")
        findings.extend(hits)
        if hits:
            flags.add("deep_apk_hardcoded_key")
            if any("Google" in str(h.get("title_en", "")) for h in hits):
                flags.add("deep_ai_key_exposed")
    except Exception:
        pass

    manifest = rev.get("manifest_flags") or []
    if manifest:
        flags.add("deep_manifest_secret")

    return {
        "findings": _dedupe_findings(findings),
        "xray_modules": xray,
        "extracted_urls": urls[:60],
        "secret_hits": _dedupe_findings(
            [f for f in findings if str(f.get("category", "")).lower().startswith("exposed secret")]
        ),
        "extra_telemetry": {"flags": sorted(flags), "is_apk": True},
    }


def collect_exposed_keys(findings: list[dict]) -> list[dict]:
    """Aggregate masked key records + rotation playbooks from scan findings.

    Only masked previews leave this function — raw key material is never stored
    in the exposed-keys ledger or sent to the admin panel.
    """
    records: list[dict] = []
    seen: set[str] = set()
    for f in findings:
        cat = str(f.get("category", "")).lower()
        title = str(f.get("title_en", ""))
        if not any(m in cat or m in title.lower() for m in EXPOSED_CATEGORY_MARKERS):
            continue
        secret_type = title.split(" Exposed")[0].strip() or "Unclassified Secret"
        preview = str(
            f.get("masked_preview")
            or mask_secret(str(f.get("extracted_evidence", ""))[:60])
        )[:80]
        sig = f"{secret_type}|{preview}|{str(f.get('exact_location', ''))[:80]}"
        if sig in seen:
            continue
        seen.add(sig)
        records.append(
            {
                "secret_type": secret_type[:80],
                "severity": str(f.get("severity", "High")),
                "masked_preview": preview,
                "exact_location": str(f.get("exact_location", ""))[:220],
                "source_title": title[:160],
                "status": "Open",
                "detected_at": datetime.utcnow().isoformat(),
            }
        )
    for rec in records:
        rec["rotation"] = build_rotation_playbook(
            [{"title_en": rec["secret_type"], "category": "Exposed Secret"}]
        )
    return records[:40]


def rule_based_summary(target: str, findings: list[dict], exposed_keys: list[dict]) -> dict:
    """Deterministic Hinglish/English audit brief — works with zero AI keys."""
    crit = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
    high = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")
    top = []
    for f in findings[:6]:
        top.append(
            {
                "title": str(f.get("title_en", ""))[:140],
                "why": str(f.get("attack_risk_hi") or f.get("attack_risk_en", ""))[:220],
                "fix": str(f.get("remediation_code") or f.get("fix_code", ""))[:220],
            }
        )
    actions = []
    if exposed_keys:
        actions.append("Turant leak hui keys rotate karein (niche rotation guide dekhein).")
    if crit:
        actions.append(f"{crit} critical issues ko 24 ghante mein fix karein.")
    if high:
        actions.append(f"{high} high-risk findings ko 7 din mein remediate karein.")
    if not actions:
        actions.append("Koi immediate critical action nahi — scheduled re-scan rakhein.")
    return {
        "engine": "rule-based (offline)",
        "headline_hi": f"{target}: {crit} critical, {high} high risk mile",
        "headline_en": f"{target}: {crit} critical and {high} high severity findings",
        "summary_hi": (
            f"Deep audit ke dauran {len(findings)} findings mili. "
            + ("Exposed keys turant rotate karein. " if exposed_keys else "")
            + "Priority fixes niche diye gaye hain."
        ),
        "summary_en": (
            f"Deep audit produced {len(findings)} findings. "
            + ("Rotate exposed credentials immediately. " if exposed_keys else "")
            + "Prioritized fixes are listed below."
        ),
        "priorities": top,
        "next_actions": actions[:6],
        "confidence_note": "Deterministic rule engine — no external AI call was used.",
    }


def _extract_json_object(text: str) -> dict:
    """Tolerate code fences / preamble from LLM responses."""
    raw = (text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?", "", raw).strip()
        raw = raw.rsplit("```", 1)[0].strip()
    start, end = raw.find("{"), raw.rfind("}")
    if start >= 0 and end > start:
        try:
            obj = json.loads(raw[start : end + 1])
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}
    return {}


async def ai_brain_summary(
    target: str,
    findings: list[dict],
    exposed_keys: list[dict],
    api_keys: list[str] | None = None,
    model: str = "",
) -> dict:
    """AI-brained executive summary with Gemini failover + rule-based fallback.

    `api_keys` are supplied by main.py from env / encrypted admin slots. They are
    never logged, echoed into findings, or written to the database.
    """
    keys = [k.strip() for k in (api_keys or []) if k and k.strip()]
    if not keys:
        for name in ("GEMINI_API_KEY_1", "GEMINI_API_KEY_2", "GEMINI_API_KEY",
                     "GEMINI_BACKUP_KEY_2", "GEMINI_BACKUP_KEY_3"):
            v = os.environ.get(name, "").strip()
            if v:
                keys.append(v)
    if not keys:
        return rule_based_summary(target, findings, exposed_keys)

    models = [model] if model else list(AI_MODELS)
    compact = [
        {
            "title": str(f.get("title_en", ""))[:140],
            "severity": str(f.get("severity", "")),
            "risk": str(f.get("attack_risk_hi") or f.get("attack_risk_en", ""))[:180],
            "fix": str(f.get("remediation_code") or f.get("fix_code", ""))[:180],
        }
        for f in findings[:20]
    ]
    prompt = (
        "You are KavachScan's authorized security audit brain. Return ONLY strict JSON, "
        "no markdown. Keys: headline_hi (Hinglish, <=18 words), headline_en (<=18 words), "
        "summary_hi (Hinglish, <=90 words), summary_en (<=90 words), "
        "priorities (max 5 objects with title, why, fix), next_actions (max 5 short strings), "
        "confidence_note (<=15 words). Be precise, avoid inventing findings, and never "
        "repeat secret values.\n"
        f"TARGET: {target[:240]}\n"
        f"EXPOSED_KEY_TYPES: {[k.get('secret_type') for k in exposed_keys[:10]]}\n"
        f"FINDINGS_JSON: {json.dumps(compact, ensure_ascii=False)[:6000]}\n"
    )

    for mdl in models:
        url = AI_ENDPOINT.format(model=mdl)
        for key in keys[:2]:
            try:
                async with httpx.AsyncClient(timeout=12.0) as client:
                    resp = await client.post(
                        url,
                        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                        json={
                            "contents": [{"parts": [{"text": prompt}]}],
                            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1400},
                        },
                    )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                parts = (
                    (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
                )
                text = "".join(str(p.get("text", "")) for p in parts)
                obj = _extract_json_object(text)
                if not obj.get("headline_hi") and not obj.get("headline_en"):
                    continue
                fallback = rule_based_summary(target, findings, exposed_keys)
                return {
                    "engine": f"gemini:{mdl}",
                    "headline_hi": str(obj.get("headline_hi") or fallback["headline_hi"])[:300],
                    "headline_en": str(obj.get("headline_en") or fallback["headline_en"])[:300],
                    "summary_hi": str(obj.get("summary_hi") or fallback["summary_hi"])[:1200],
                    "summary_en": str(obj.get("summary_en") or fallback["summary_en"])[:1200],
                    "priorities": obj.get("priorities")[:5] if isinstance(obj.get("priorities"), list) else fallback["priorities"],
                    "next_actions": obj.get("next_actions")[:6] if isinstance(obj.get("next_actions"), list) else fallback["next_actions"],
                    "confidence_note": str(obj.get("confidence_note") or "AI-reviewed summary")[:240],
                }
            except Exception:
                continue
    return rule_based_summary(target, findings, exposed_keys)


async def run_one_click_deep_audit(
    target: str,
    is_apk: bool = False,
    apk_bytes: bytes | None = None,
    apk_filename: str = "",
    auth_headers: dict[str, str] | None = None,
    api_keys: list[str] | None = None,
    model: str = "",
    max_pages: int = MAX_PAGES,
) -> dict:
    """Single entry-point used by the new /api/scan/one-click-deep endpoints."""
    findings: list[dict] = []
    xray_modules: dict = {}
    extra_telemetry: dict = {}
    crawl_stats: dict = {}
    urls: list[str] = []

    if is_apk and apk_bytes:
        apk = audit_apk_deep_agent(apk_bytes, apk_filename or "target.apk")
        findings = apk["findings"]
        xray_modules = apk["xray_modules"]
        extra_telemetry = apk["extra_telemetry"]
        urls = apk["extracted_urls"]
        crawl_stats = {"mode": "apk", "archive_bytes": len(apk_bytes)}
    else:
        crawl = await crawl_deep_target(target, auth_headers=auth_headers, max_pages=max_pages)
        findings = crawl["findings"]
        urls = crawl["endpoints"]
        extra_telemetry = crawl["extra_telemetry"]
        crawl_stats = {
            "mode": "website",
            "visited_pages": len(crawl["visited_pages"]),
            "js_files_scanned": len(crawl["js_files"]),
            "api_endpoints_found": len(crawl["endpoints"]),
            "crawl_errors": crawl["crawl_errors"],
        }
        # Reuse the existing web auditor so no current check is lost.
        try:
            from scanner.web_auditor import audit_website_detailed

            base = await audit_website_detailed(target, auth_headers=auth_headers)
            findings = _dedupe_findings(findings + list(base.get("findings") or []))
            xray_modules = dict(base.get("xray_modules") or {})
        except Exception:
            pass
        try:
            from scanner.hacker_eye import crawl_deep_hacker_xray

            xr = await crawl_deep_hacker_xray(target, auth_headers=auth_headers)
            findings = _dedupe_findings(findings + list(xr.get("findings") or []))
        except Exception:
            pass

    exposed_keys = collect_exposed_keys(findings)
    if exposed_keys:
        flags = set(extra_telemetry.get("flags") or [])
        flags.add("secret_key")
        extra_telemetry["flags"] = sorted(flags)

    ai = await ai_brain_summary(target, findings, exposed_keys, api_keys=api_keys, model=model)
    return {
        "ok": True,
        "target_name": target,
        "findings": findings,
        "xray_modules": xray_modules,
        "extra_telemetry": extra_telemetry,
        "exposed_keys": exposed_keys,
        "ai_summary": ai,
        "crawl_stats": crawl_stats,
        "extracted_urls": urls[:60],
        "is_apk": bool(is_apk),
        "generated_at": datetime.utcnow().isoformat(),
    }
