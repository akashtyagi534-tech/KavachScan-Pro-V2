"""KavachScan Pro Max — Unified APK -> Server -> Wallet/Game-Logic audit (v4.7.0).

Additive orchestration layer:

  Stage 1  Deep APK / DEX / manifest inspection (existing analyzer).
  Stage 2  Auto-discovered backend origins are validated and deep-crawled.
  Stage 3  Safe, read-only wallet / withdrawal / game-logic probes
           (HEAD / GET / OPTIONS only — never a state-changing write).
  Stage 4  Bilingual AI verdict with a deterministic rule-based fallback.

Safety boundary:
  * No destructive writes, logins, OTP submissions or payment calls.
  * Only public targets validated by scanner.web_auditor.is_public_target.
  * No API key or raw credential is ever logged or written into findings.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from scanner.one_click_agent import (
    AI_ENDPOINT,
    AI_MODELS,
    _dedupe_findings,
    _extract_json_object,
    _mk_finding,
    audit_apk_deep_agent,
    collect_exposed_keys,
    run_one_click_deep_audit,
)
from scanner.secrets_engine import is_ignored_framework_url
from scanner.web_auditor import is_public_target, normalize_url

# Ad / analytics / SDK noise — isolate real game, wallet and backend hosts.
ANALYTICS_SUFFIXES = (
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "googleads.g.doubleclick.net",
    "googleadservices.com",
    "googleapis.com",
    "gstatic.com",
    "facebook.com",
    "facebook.net",
    "fbcdn.net",
    "adjust.com",
    "adjust.io",
    "adjust.net.in",
    "branch.io",
    "umeng.com",
    "bugly.qq.com",
    "aliyuncs.com",
    "qcloud.com",
    "appsflyer.com",
    "amplitude.com",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "sentry.io",
    "bugsnag.com",
    "firebaseio.com",
    "crashlytics.com",
    "unity3d.com",
    "unity.com",
    "onesignal.com",
    "braze.com",
    "moengage.com",
    "clevertap.com",
    "cloudfront.net",
    "akamaihd.net",
    "jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "w3.org",
    "schemas.android.com",
    "android.com",
    "apache.org",
    "mozilla.org",
    "developer.android.com",
    "flutter.dev",
    "dart.dev",
    "kotlinlang.org",
    "gradle.org",
    "stackoverflow.com",
    "json-schema.org",
)

# Prefix/suffix noise that should never be auto-crawled as a "backend" even
# though it is not an analytics SDK. An explicit target_url is still honoured.
AUTO_EXTRACT_IGNORE_SUFFIXES = ANALYTICS_SUFFIXES + (
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "gitlab.com",
    "bitbucket.org",
    "example.com",
    "example.org",
    "example.net",
    "youtube.com",
    "youtu.be",
    "unicode.org",
    "purl.org",
    "xmlns.com",
    "schema.org",
    "json-schema.org",
    "wa.me",
    "whatsapp.com",
    "t.me",
    "telegram.org",
    "play.google.com",
    "apps.apple.com",
    "instagram.com",
    "linkedin.com",
    "twitter.com",
    "x.com",
    "npmjs.com",
    "pub.dev",
    "maven.org",
    "eligrey.com",
    "adjust.cn",
    "adjust.world",
    "crbug.com",
    "chromium.org",
    "openoffice.org",
    "oasis-open.org",
    "libreoffice.org",
    "w3c.org",
    "ieee.org",
    "iso.org",
    "linux.org",
    "openjdk.org",
    "sun.com",
    "jetbrains.com",
    "gradle.org",
    "reactjs.org",
    "vuejs.org",
    "sqlite.org",
    "curl.se",
    "cocos.com",
    "cocos2d-x.org",
    "cocos.org",
    "tensorflow.org",
    "googlesource.com",
    "google.com",
    "google.dev",
    "golang.org",
    "python.org",
    "nodejs.org",
    "rust-lang.org",
    "openssl.org",
    "bouncycastle.org",
    "oracle.com",
    "microsoft.com",
    "apple.com",
    "adobe.com",
    "ietf.org",
    "rfc-editor.org",
    "iana.org",
    "creativecommons.org",
    "gnu.org",
    "kernel.org",
    "amazon.com",
    "s3.amazonaws.com",
    "amazonaws.com",
    "cloudflare.com",
    "saxproject.org",
    "xmlpull.org",
    "xml.org",
    "openxmlformats.org",
    "cloud.google.com",
    "readthedocs.io",
    "gitbook.io",
    "medium.com",
    "dev.to",
    "client-site.com",
    "target-webapp.com",
    "yourdomain.com",
    "your-domain.com",
    "domain.com",
    "test.com",
    "site.com",
    "website.com",
    "company.com",
    "acme.com",
    "localhost",
    "127.0.0.1",
    "example",
    "test",
    "invalid",
)

WALLET_SEGMENTS = (
    "wallet",
    "withdraw",
    "withdrawal",
    "balance",
    "payout",
    "deposit",
    "payment",
    "transaction",
    "ledger",
    "cashout",
)
GAME_SEGMENTS = ("game", "result", "bonus", "reward", "spin", "bet", "tournament", "credit")
AUTH_SEGMENTS = ("login", "auth", "otp", "verify", "token", "session", "signup", "register")
MONEY_FLOW_SEGMENTS = WALLET_SEGMENTS + GAME_SEGMENTS

SENSITIVE_MARKERS = (
    "balance",
    "wallet",
    "withdraw",
    "withdrawal",
    "amount",
    "currency",
    "user_id",
    "account",
    "ledger",
    "transaction",
    "bonus",
    "reward",
    "payout",
    "credit",
)

WALLET_RULES: dict[str, dict] = {
    "wallet_auth_gate": {
        "title_en": "Wallet / Withdrawal Endpoint Missing Bearer Auth Gate",
        "title_hi": "Wallet / Withdrawal endpoint bina auth token ke data de raha hai",
        "category": "FinTech & Business Logic",
        "severity": "Critical",
        "risk_en": "An unauthenticated caller can read wallet or withdrawal data and may trigger money movement.",
        "risk_hi": "Bina token ke wallet/withdrawal data mile to attacker seedha balance ya payout flow target kar sakta hai.",
        "fix": "# Enforce server-side JWT/session validation + object ownership on every wallet route.",
        "check_id": "CHK-1021",
    },
    "wallet_cleartext": {
        "title_en": "Sensitive Financial API Over Cleartext HTTP / usesCleartextTraffic",
        "title_hi": "Financial API cleartext HTTP ya usesCleartextTraffic par chal raha hai",
        "category": "FinTech & Business Logic",
        "severity": "Critical",
        "risk_en": "Plain HTTP lets a network attacker read or alter wallet and game API traffic.",
        "risk_hi": "HTTP traffic MITM se padha ya badla ja sakta hai, jisse token aur wallet requests leak hoti hain.",
        "fix": "# Force HTTPS + HSTS and set android:usesCleartextTraffic=\"false\" in release builds.",
        "check_id": "CHK-1022",
    },
    "wallet_no_pinning": {
        "title_en": "Missing Certificate Pinning on Financial / Gaming APK",
        "title_hi": "Financial / Gaming APK mein certificate pinning nahi mila",
        "category": "Mobile Binary Deep Checks",
        "severity": "High",
        "risk_en": "Without pinning, a user-installed proxy CA can intercept tokens on a rooted or test device.",
        "risk_hi": "Pinning na hone se rooted/test device par proxy CA install karke API token intercept ho sakta hai.",
        "fix": "# Add a network_security_config pin-set or OkHttp CertificatePinner for the API domain.",
        "check_id": "CHK-1023",
    },
    "wallet_cors_wildcard": {
        "title_en": "Permissive CORS on Wallet / Withdrawal API",
        "title_hi": "Wallet / Withdrawal API par wildcard CORS allowed hai",
        "category": "FinTech & Business Logic",
        "severity": "High",
        "risk_en": "Any website can call the API from a victim browser if cookies or bearer tokens are present.",
        "risk_hi": "Wildcard CORS se kisi bhi website se victim browser ke through wallet API call ho sakti hai.",
        "fix": "# Replace Access-Control-Allow-Origin: * with a strict server-side origin allowlist.",
        "check_id": "CHK-1024",
    },
    "wallet_no_rate_limit": {
        "title_en": "Missing Rate-Limit Headers on Auth / OTP / Withdrawal API",
        "title_hi": "Auth / OTP / Withdrawal API par rate-limit headers nahi mile",
        "category": "Auth, Session & Token Security",
        "severity": "Medium",
        "risk_en": "Unbounded OTP or withdrawal attempts enable brute force and balance draining scripts.",
        "risk_hi": "Rate limit na hone se OTP brute force aur repeated withdrawal abuse possible hai.",
        "fix": "# Add per-IP + per-account limits and return X-RateLimit-* / Retry-After headers.",
        "check_id": "CHK-1025",
    },
    "wallet_openapi_schema": {
        "title_en": "Exposed Swagger / OpenAPI / GraphQL Reveals Wallet or Game Mutation Schema",
        "title_hi": "Swagger / OpenAPI / GraphQL docs wallet ya game mutation schema expose kar rahe hain",
        "category": "API & GraphQL Deep Checks",
        "severity": "Medium",
        "risk_en": "Public API docs hand attackers the exact wallet, bonus and result-mutation parameter names.",
        "risk_hi": "Public docs se attacker ko wallet, bonus aur result-mutation parameters ke exact naam mil jaate hain.",
        "fix": "# Disable /docs, /openapi.json and GraphQL introspection in production or protect them behind admin SSO.",
        "check_id": "CHK-1026",
    },
    "wallet_jwt_hygiene": {
        "title_en": "Weak or Unverified JWT / Session Token Handling",
        "title_hi": "JWT / session token handling weak ya unverified mila",
        "category": "Auth, Session & Token Security",
        "severity": "High",
        "risk_en": "alg=none, missing exp or unverified tokens can be replayed to withdraw funds after logout.",
        "risk_hi": "alg=none, missing exp ya unverified token replay karke logout ke baad bhi wallet access ho sakta hai.",
        "fix": "# Reject alg=none, pin RS256/ES256, enforce short exp, issuer/audience checks and server-side revocation.",
        "check_id": "CHK-1027",
    },
    "wallet_exported_components": {
        "title_en": "Unprotected Exported Components / Deep Links Triggering Payment or Reward Flows",
        "title_hi": "Exported Android components / deep links se payment ya reward flow trigger ho sakta hai",
        "category": "Mobile Binary Deep Checks",
        "severity": "High",
        "risk_en": "Another installed app can invoke exported activities/services or deep links to trigger reward or payment intents without permission.",
        "risk_hi": "Phone par installed koi bhi dusra app exported activity/service ya deep link se reward/payment intent trigger kar sakta hai.",
        "fix": "# Set android:exported=\"false\" + signature permission on money-related components and validate every deep-link parameter.",
        "check_id": "CHK-1028",
    },
    "wallet_debug_backup": {
        "title_en": "Debuggable App or ADB Backup Enabled (Wallet / Session Storage Exposure)",
        "title_hi": "Debuggable app ya ADB backup ON hai (wallet / session storage expose)",
        "category": "Mobile Binary Deep Checks",
        "severity": "Medium",
        "risk_en": "adb backup or run-as can dump local SQLite/SharedPreferences containing wallet and session tokens.",
        "risk_hi": "adb backup ya run-as se local SQLite/SharedPreferences dump hokar wallet aur session tokens leak ho sakte hain.",
        "fix": "# Set android:debuggable=\"false\" and android:allowBackup=\"false\" with dataExtractionRules in release builds.",
        "check_id": "CHK-1029",
    },
    "wallet_no_antireplay": {
        "title_en": "Missing Anti-Replay / Idempotency Headers on Transaction or Reward Endpoints",
        "title_hi": "Transaction / reward endpoints par anti-replay ya idempotency headers nahi mile",
        "category": "FinTech & Business Logic",
        "severity": "Medium",
        "risk_en": "Without an idempotency key or replay guard, a captured transaction or reward request can be re-submitted multiple times.",
        "risk_hi": "Idempotency key ya replay guard na hone se captured transaction/reward request ko baar-baar replay kiya ja sakta hai.",
        "fix": "# Require Idempotency-Key / signed nonce + timestamp on every transaction and reward mutation; reject duplicates server-side.",
        "check_id": "CHK-1030",
    },
}


# ---------------------------------------------------------------------------
# Stage 1/2 helpers — origin extraction and safe validation
# ---------------------------------------------------------------------------
def _host_ignored(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return True
    if any(h == s or h.endswith("." + s) for s in ANALYTICS_SUFFIXES):
        return True
    if ":" in h:  # non-standard port is fine, but an IPv6 literal is not a useful origin
        h = h.split(":", 1)[0]
    return False


def _looks_like_file(path: str) -> bool:
    low = (path or "").lower()
    return any(
        low.endswith(ext)
        for ext in (
            ".png",
            ".jpg",
            ".jpeg",
            ".gif",
            ".webp",
            ".svg",
            ".css",
            ".woff",
            ".woff2",
            ".ttf",
            ".ico",
            ".mp4",
            ".mp3",
        )
    )


def extract_backend_origins(urls: list[str], limit: int = 3) -> list[dict]:
    """Filter analytics/SDK noise and return ranked real backend origins."""
    by_host: dict[str, dict] = {}
    for raw in urls or []:
        text = str(raw or "").strip()
        if not text or len(text) > 2000:
            continue
        if not text.startswith(("http://", "https://")):
            text = "https://" + text.lstrip("/")
        try:
            p = urlparse(text)
        except Exception:
            continue
        host = (p.hostname or "").lower().rstrip(".")
        if not host or "." not in host or _host_ignored(host):
            continue
        if any(
            host == suffix or host.endswith("." + suffix)
            for suffix in AUTO_EXTRACT_IGNORE_SUFFIXES
        ):
            continue
        if is_ignored_framework_url(text) or _looks_like_file(p.path):
            continue
        entry = by_host.setdefault(
            host,
            {"host": host, "https": "", "http": "", "paths": set(), "hits": 0},
        )
        entry["hits"] += 1
        origin = f"{p.scheme}://{p.netloc}"
        if p.scheme == "https":
            entry["https"] = entry["https"] or origin
        else:
            entry["http"] = entry["http"] or origin
        path = (p.path or "").strip()
        if path and path != "/" and len(path) <= 180:
            entry["paths"].add(path)

    ranked = sorted(by_host.values(), key=lambda e: (-int(e["hits"]), e["host"]))
    out: list[dict] = []
    for e in ranked[: max(1, limit)]:
        origin = e["https"] or e["http"]
        out.append(
            {
                "origin": origin,
                "host": e["host"],
                "cleartext_available": bool(e["http"]),
                "prefers_https": bool(e["https"]),
                "sample_paths": sorted(e["paths"])[:12],
                "hits": int(e["hits"]),
            }
        )
    return out


def _candidate_paths(entry: dict, segments: tuple[str, ...], limit: int = 10) -> list[str]:
    paths: list[str] = []
    sample = [str(p) for p in (entry.get("sample_paths") or [])]
    for p in sample:
        low = p.lower()
        if any(seg in low for seg in segments):
            paths.append(p if p.startswith("/") else "/" + p)
    prefixes = ["/api/v1", "/api", ""] if any("/api" in p.lower() for p in sample) else ["/api", ""]
    for prefix in prefixes:
        for seg in segments:
            paths.append(f"{prefix}/{seg}")

    cleaned: list[str] = []
    for p in paths:
        p = re.sub(r"/{2,}", "/", p.strip())
        if not p.startswith("/"):
            p = "/" + p
        if p not in cleaned:
            cleaned.append(p)
    return cleaned[:limit]


def _static_html_without_mutation(text: str, content_type: str = "") -> bool:
    head = (text or "").lstrip()[:4000].lower()
    if not (
        "text/html" in (content_type or "").lower()
        or head.startswith(("<!doctype html", "<html"))
    ):
        return False
    if not head.startswith(("<!doctype html", "<html")):
        return False
    return (
        re.search(
            r'(?i)"(code|status|balance|wallet|success|data|token)"\s*:',
            (text or "")[:200_000],
        )
        is None
    )


def _body_has_marker(body: str) -> bool:
    low = (body or "").lower()
    return any(marker in low for marker in SENSITIVE_MARKERS)


def _safe_header_snippet(headers: dict) -> str:
    keys = ("content-type", "access-control-allow-origin", "x-ratelimit-limit", "retry-after")
    parts = [f"{k}={headers.get(k)}" for k in keys if headers.get(k)]
    return "; ".join(parts)[:220]


async def _request(
    client: httpx.AsyncClient, method: str, url: str
) -> tuple[httpx.Response | None, str]:
    try:
        resp = await client.request(method, url)
        body = ""
        if method.upper() != "HEAD" and len(resp.content or b"") <= 200_000:
            body = resp.text[:200_000]
        return resp, body
    except Exception:
        return None, ""


def _decode_jwt_part(part: str) -> dict:
    try:
        pad = "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode(part + pad)
        obj = json.loads(raw.decode("utf-8", errors="ignore"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _jwt_hygiene_flags(text: str) -> set[str]:
    flags: set[str] = set()
    for match in re.finditer(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}", text or ""):
        token = match.group(0)
        parts = token.split(".")
        if len(parts) < 2:
            continue
        header = _decode_jwt_part(parts[0])
        payload = _decode_jwt_part(parts[1])
        alg = str(header.get("alg") or "").lower()
        if alg in ("none", ""):
            flags.add("wallet_jwt_hygiene")
        exp = payload.get("exp")
        if exp is None:
            flags.add("wallet_jwt_hygiene")
        else:
            try:
                if int(exp) < int(datetime.now(timezone.utc).timestamp()):
                    flags.add("wallet_jwt_hygiene")
            except Exception:
                flags.add("wallet_jwt_hygiene")
    return flags


async def _probe_origin(
    entry: dict,
) -> dict:
    """Read-only OPTIONS / HEAD / GET probes for one origin. Never writes data."""
    origin = entry["origin"]
    flags: set[str] = set()
    probes: list[dict] = []
    money_flow: list[dict] = []
    openapi_urls: list[str] = []
    jwt_texts: list[str] = []
    write_probe_seen = False
    idempotency_seen = False

    headers = {
        "User-Agent": "KavachScan-Authorized-Audit/4.7 (+defensive-read-only)",
        "Accept": "application/json, text/html;q=0.9, */*;q=0.5",
    }
    timeout = httpx.Timeout(6.0, connect=4.0)
    async with httpx.AsyncClient(
        timeout=timeout, follow_redirects=False, headers=headers, verify=True
    ) as client:
        # Root page for JWT/documentation leakage (safe GET).
        try:
            root_resp, root_body = await _request(client, "GET", origin + "/")
            if root_body:
                jwt_texts.append(root_body[:120_000])
                if "swagger" in root_body.lower() or "openapi" in root_body.lower():
                    pass
            if root_resp is not None and root_resp.headers.get("access-control-allow-origin") == "*":
                flags.add("wallet_cors_wildcard")
        except Exception:
            pass

        # Probe wallet / game / auth read-only routes.
        candidates = _candidate_paths(entry, MONEY_FLOW_SEGMENTS + AUTH_SEGMENTS, limit=8)
        for path in candidates[:6]:
            url = origin + path
            low = path.lower()
            money = any(seg in low for seg in MONEY_FLOW_SEGMENTS)
            auth = any(seg in low for seg in AUTH_SEGMENTS)
            write_like = any(
                seg in low
                for seg in ("withdraw", "withdrawal", "payout", "deposit", "payment", "order", "bet", "spin", "cashout")
            )

            opt_resp, _ = await _request(client, "OPTIONS", url)
            cors = False
            if opt_resp is not None:
                acao = str(opt_resp.headers.get("access-control-allow-origin") or "")
                if acao.strip() in ("*", origin):
                    cors = True
                if money and acao.strip() == "*":
                    flags.add("wallet_cors_wildcard")
                opt_allow = str(opt_resp.headers.get("access-control-allow-headers") or "").lower()
                if "idempotency" in opt_allow or "x-request-id" in opt_allow:
                    idempotency_seen = True

            # Read-only routes use GET so response bodies can be inspected;
            # write-like routes are only ever touched with HEAD.
            method = "HEAD" if write_like else "GET"
            resp, body = await _request(client, method, url)
            if resp is None:
                continue
            status = int(resp.status_code)
            ctype = str(resp.headers.get("content-type") or "").lower()
            if status in (405, 501) and not write_like:
                resp, body = await _request(client, "GET", url)
                if resp is None:
                    continue
                status = int(resp.status_code)
                ctype = str(resp.headers.get("content-type") or "").lower()

            snippet = _safe_header_snippet(dict(resp.headers))
            probe = {
                "method": "HEAD" if write_like else "GET",
                "path": path,
                "status": status,
                "content_type": ctype.split(";")[0][:60],
                "cors_wildcard": cors,
                "rate_limit_present": bool(
                    resp.headers.get("x-ratelimit-limit")
                    or resp.headers.get("x-ratelimit-remaining")
                    or resp.headers.get("ratelimit-limit")
                    or resp.headers.get("retry-after")
                ),
                "response_hint": snippet,
            }
            probes.append(probe)

            if money and status in (200, 201, 202, 203):
                json_like = "json" in ctype or body.strip().startswith(("{", "["))
                wallet_like = any(seg in low for seg in ("wallet", "balance", "withdraw", "withdrawal", "payout"))
                if not _static_html_without_mutation(body, ctype) and (
                    _body_has_marker(body) or (json_like and wallet_like and len(body.strip()) > 2)
                ):
                    # CHK-1021 covers every money-flow read surface, including
                    # game result / bonus routes that answer without a session.
                    flags.add("wallet_auth_gate")
                    money_flow.append(
                        {
                            "path": path,
                            "status": status,
                            "risk": "unauthenticated_data_exposure",
                            "evidence": f"{path} -> HTTP {status} ({ctype.split(';')[0] or 'unknown'})",
                        }
                    )

            if write_like and status not in (404, 410, 501):
                write_probe_seen = True
                resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                if any("idempotency" in k or k == "x-request-id" for k in resp_headers):
                    idempotency_seen = True

            if (auth or "withdraw" in low) and status in (200, 401, 403, 429):
                if status != 429 and not probe["rate_limit_present"]:
                    flags.add("wallet_no_rate_limit")

            if body:
                jwt_texts.append(body[:60_000])

        # OpenAPI / Swagger schema exposure (safe GET).
        for doc_path in ("/openapi.json", "/api/openapi.json", "/swagger.json", "/v3/api-docs"):
            resp, body = await _request(client, "GET", origin + doc_path)
            if resp is None or resp.status_code != 200 or not body.strip().startswith("{"):
                continue
            try:
                doc = json.loads(body)
            except Exception:
                continue
            if not isinstance(doc, dict) or not doc.get("paths"):
                continue
            wallet_paths = [
                p for p in doc.get("paths", {}) if any(seg in str(p).lower() for seg in MONEY_FLOW_SEGMENTS)
            ]
            if wallet_paths:
                openapi_urls.append(origin + doc_path)
                flags.add("wallet_openapi_schema")
                break

        # JWT hygiene from observed HTML / JS / JSON (never logs raw tokens).
        for text in jwt_texts:
            flags |= _jwt_hygiene_flags(text)

    # Cleartext is only a wallet-level risk when a money/auth surface is present;
    # a bare http:// namespace link must not raise a financial finding.
    sample_low = " ".join(str(p) for p in (entry.get("sample_paths") or [])).lower()
    has_money_surface = any(
        seg in sample_low for seg in MONEY_FLOW_SEGMENTS + AUTH_SEGMENTS
    ) or bool(money_flow)

    # CHK-1030 — a live transaction/reward route exists but neither OPTIONS nor
    # the response advertises any idempotency/replay guard.
    if has_money_surface and write_probe_seen and not idempotency_seen:
        flags.add("wallet_no_antireplay")

    return {
        "origin": origin,
        "flags": flags,
        "probes": probes[:12],
        "money_flow_endpoints": money_flow[:8],
        "openapi_urls": openapi_urls[:3],
        "jwt_observed": bool(jwt_texts),
        "cleartext": bool(entry.get("cleartext_available")),
        "has_money_surface": has_money_surface,
    }


# ---------------------------------------------------------------------------
# Stage 3/4 — status builders, findings and AI verdict
# ---------------------------------------------------------------------------
def _penalty(findings: list[dict]) -> int:
    weights = {"critical": 22, "high": 12, "medium": 5, "low": 1, "info": 0}
    total = 0
    for f in findings:
        sev = str(f.get("severity", "")).lower()
        total += weights.get(sev, 0)
    return total


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "E"


def _status_from_findings(findings: list[dict], prefix: str) -> dict:
    score = max(0, 100 - _penalty(findings))
    summary = {
        "critical": sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical"),
        "high": sum(1 for f in findings if str(f.get("severity", "")).lower() == "high"),
        "medium": sum(1 for f in findings if str(f.get("severity", "")).lower() == "medium"),
        "low": sum(1 for f in findings if str(f.get("severity", "")).lower() == "low"),
    }
    return {
        "prefix": prefix,
        "score": score,
        "grade": _grade(score),
        "finding_count": len(findings),
        "severity": summary,
        "verdict_en": (
            f"Score {score}/100 (Grade {_grade(score)}) with {summary['critical']} critical "
            f"and {summary['high']} high findings."
        ),
        "verdict_hi": (
            f"Score {score}/100 (Grade {_grade(score)}), {summary['critical']} critical aur "
            f"{summary['high']} high risk findings mile."
        ),
    }


def _app_status(findings: list[dict], xray: dict, filename: str, sha256: str) -> dict:
    apk_findings = [
        f
        for f in findings
        if any(
            key in str(f.get("category", "")).lower()
            for key in ("apk", "mobile", "binary", "cryptography")
        )
        or "apk" in str(f.get("title_en", "")).lower()
    ]
    status = _status_from_findings(apk_findings or findings, "App")
    rev = xray.get("reverse_engineering") or {}
    manifest_flags = list(rev.get("manifest_flags") or [])
    status.update(
        {
            "applicable": True,
            "filename": filename,
            "sha256": sha256,
            "package_name": rev.get("package_name") or "",
            "manifest_gaps": manifest_flags[:12],
            "endpoints_found": len(rev.get("extracted_api_urls") or []),
            "pinning_present": rev.get("ssl_pinning_present"),
            "app_risk_en": (
                "APK-level risk: "
                + (
                    "MITM / token theft is realistic because pinning or cleartext protections are weak."
                    if any("cleartext" in m.lower() or "pinning" in m.lower() for m in manifest_flags)
                    else "manifest gaps and embedded endpoints increase reverse-engineering exposure."
                )
            ),
            "app_risk_hi": (
                "App-level risk: "
                + (
                    "MITM / token theft realistic hai kyunki cleartext ya pinning protection weak dikh raha hai."
                    if any("cleartext" in m.lower() or "pinning" in m.lower() for m in manifest_flags)
                    else "manifest gaps aur embedded endpoints se reverse engineering ka risk badhta hai."
                )
            ),
            "top_risks": [
                str(f.get("title_en", ""))[:140]
                for f in (apk_findings or findings)[:6]
                if str(f.get("title_en", "")).strip()
            ],
        }
    )
    return status


def _server_status(origins: list[dict], run_results: list[dict], exposed_keys: list[dict]) -> dict:
    server_findings: list[dict] = []
    origin_rows: list[dict] = []
    for run in run_results:
        origin = run.get("origin", "")
        fs = run.get("findings") or []
        server_findings.extend(fs)
        origin_rows.append(
            {
                "origin": origin,
                "status": "scanned" if run.get("scanned") else "skipped",
                "reason": run.get("reason", ""),
                "score": max(0, 100 - _penalty(fs)),
                "grade": _grade(max(0, 100 - _penalty(fs))),
                "findings": len(fs),
                "critical": sum(1 for f in fs if str(f.get("severity", "")).lower() == "critical"),
                "high": sum(1 for f in fs if str(f.get("severity", "")).lower() == "high"),
                "exposed_keys": int(run.get("exposed_key_count") or 0),
                "crawl_pages": int(run.get("visited_pages") or 0),
            }
        )
    status = _status_from_findings(server_findings, "Server")
    status.update(
        {
            "applicable": bool(origins),
            "origins": origin_rows,
            "discovered_origins": [o.get("origin") for o in origins],
            "exposed_keys_count": len(exposed_keys),
            "server_risk_en": (
                "Server-level risk: "
                + (
                    "discovered backend origins expose auth/CORS/secrets gaps that can be reached directly."
                    if server_findings
                    else "no direct server exposure was confirmed, but continuous monitoring is still required."
                )
            ),
            "server_risk_hi": (
                "Server-level risk: "
                + (
                    "discovered backend origins par auth/CORS/secrets gaps direct reachable hain."
                    if server_findings
                    else "direct server exposure confirm nahi hui, lekin continuous monitoring zaroori hai."
                )
            ),
        }
    )
    return status


def _wallet_status(
    flags: set[str],
    app_status: dict,
    probe_results: list[dict],
    origins: list[dict],
) -> dict:
    triggered = [rule for rule in WALLET_RULES if rule in flags]
    ids = [WALLET_RULES[r]["check_id"] for r in triggered]
    money_flow: list[dict] = []
    for res in probe_results:
        money_flow.extend(res.get("money_flow_endpoints") or [])
    critical = any(WALLET_RULES[r]["severity"] == "Critical" for r in triggered)
    high = any(WALLET_RULES[r]["severity"] == "High" for r in triggered)
    if critical:
        risk = "HIGH"
    elif high:
        risk = "MEDIUM-HIGH"
    elif triggered:
        risk = "MEDIUM"
    else:
        risk = "LOW" if origins else "NOT_APPLICABLE"

    if critical or "wallet_auth_gate" in flags:
        verdict_en = (
            "Wallet / game-logic risk: YES — an attacker may replay or intercept a token and "
            "read wallet data, forge game results or tamper client-supplied amount fields. "
            "Fix auth gates, server-side amount recomputation and TLS/pinning before launch."
        )
        verdict_hi = (
            "Wallet / game-logic risk: HAAN — attacker token replay/intercept karke wallet data padh sakta hai, "
            "game result forge ya client amount tamper kar sakta hai. Launch se pehle auth gate, "
            "server-side amount validation aur TLS/pinning fix karein."
        )
    elif high or triggered:
        verdict_en = (
            "Wallet / game-logic risk: PARTIAL — no direct money movement was proven, but "
            "hardening gaps (CORS, rate limit, JWT, open docs or pinning) make token abuse easier."
        )
        verdict_hi = (
            "Wallet / game-logic risk: PARTIAL — direct money movement prove nahi hua, lekin "
            "CORS, rate limit, JWT, open docs ya pinning gaps token abuse ko aasan banate hain."
        )
    elif origins:
        verdict_en = (
            "Wallet / game-logic risk: LOW — no unauthenticated wallet response or tamper path "
            "was observed in this safe read-only pass. Keep re-testing after every release."
        )
        verdict_hi = (
            "Wallet / game-logic risk: LOW — is safe read-only pass mein koi unauthenticated wallet "
            "response ya tamper path nahi mila. Har release ke baad dobara test karein."
        )
    else:
        verdict_en = (
            "Wallet / game-logic risk: NOT APPLICABLE — no public backend origin was discovered "
            "from this target, so no live wallet API could be checked."
        )
        verdict_hi = (
            "Wallet / game-logic risk: NOT APPLICABLE — is target se koi public backend origin "
            "discover nahi hua, isliye live wallet API check nahi ho payi."
        )

    return {
        "applicable": bool(origins),
        "risk": risk,
        "triggered_checks": ids,
        "triggered_rules": triggered,
        "money_flow_endpoints": money_flow[:10],
        "probes": [
            {"origin": r.get("origin"), "probes": (r.get("probes") or [])[:8]} for r in probe_results
        ],
        "openapi_urls": [u for r in probe_results for u in (r.get("openapi_urls") or [])][:5],
        "verdict_en": verdict_en,
        "verdict_hi": verdict_hi,
    }


def _wallet_findings(flags: set[str], wallet_status: dict, origins: list[dict]) -> list[dict]:
    findings: list[dict] = []
    first_origin = origins[0]["origin"] if origins else "discovered backend API"
    evidence_base = wallet_status.get("money_flow_endpoints") or []
    for rule in wallet_status.get("triggered_rules") or []:
        spec = WALLET_RULES.get(rule)
        if not spec:
            continue
        if rule == "wallet_cleartext":
            location = first_origin.replace("https://", "http://")
            evidence = "Cleartext financial transport / usesCleartextTraffic=true observed"
        elif rule == "wallet_no_pinning":
            location = "APK -> AndroidManifest.xml / classes.dex"
            evidence = "No CertificatePinner / network_security_config pin-set found"
        elif rule == "wallet_openapi_schema":
            location = (wallet_status.get("openapi_urls") or [first_origin])[0]
            evidence = "Public OpenAPI/Swagger document exposes wallet paths"
        elif rule == "wallet_exported_components":
            location = "APK -> AndroidManifest.xml"
            evidence = "Unprotected exported components / deep links present in a wallet-enabled APK"
        elif rule == "wallet_debug_backup":
            location = "APK -> AndroidManifest.xml"
            evidence = "android:debuggable=true or android:allowBackup=true with wallet/session storage"
        elif rule == "wallet_no_antireplay":
            location = str((evidence_base[0] if evidence_base else {}).get("path") or first_origin)
            evidence = "Live transaction/reward route advertised no Idempotency-Key or replay guard"
        elif rule == "wallet_auth_gate":
            location = str((evidence_base[0] if evidence_base else {}).get("path") or first_origin)
            evidence = str((evidence_base[0] if evidence_base else {}).get("evidence") or "Wallet route answered without a bearer token")
        elif rule == "wallet_cors_wildcard":
            location = first_origin
            evidence = "Access-Control-Allow-Origin: * returned by wallet/auth route or root"
        elif rule == "wallet_no_rate_limit":
            location = first_origin
            evidence = "Auth/OTP/withdraw response carried no X-RateLimit-* or Retry-After header"
        elif rule == "wallet_jwt_hygiene":
            location = first_origin
            evidence = "Observed JWT with alg=none, missing exp or expired exp"
        else:
            location = first_origin
            evidence = rule

        findings.append(
            _mk_finding(
                spec["title_en"],
                spec["title_hi"],
                spec["category"],
                spec["severity"],
                location,
                evidence,
                spec["risk_en"],
                spec["risk_hi"],
                spec["fix"],
                rule_key=rule,
            )
        )
    # Inventory coverage finding (INFO) keeps the money-flow audit visible in the PDF.
    if origins:
        findings.append(
            _mk_finding(
                "Financial API Inventory & Money-Flow Audit Coverage",
                "Financial API inventory aur money-flow audit coverage complete hui",
                "FinTech & Business Logic",
                "Info",
                first_origin,
                f"Origins checked: {len(origins)}; wallet/game routes observed: "
                f"{len(wallet_status.get('money_flow_endpoints') or [])}",
                "Inventory makes future wallet regressions easier to spot and re-test.",
                "Inventory se future wallet regressions ko dobara test karna aasan hota hai.",
                "# Keep wallet endpoint inventory and re-run the unified audit after every release.",
                rule_key="wallet_inventory_audit",
            )
        )
    return findings


def _fallback_unified_verdict(
    target_name: str,
    app_status: dict,
    server_status: dict,
    wallet_status: dict,
) -> dict:
    return {
        "engine": "rule-based (offline)",
        "headline_hi": (
            f"{target_name}: App {app_status.get('score', '--')}/100, "
            f"Server {server_status.get('score', '--')}/100, Wallet risk {wallet_status.get('risk')}"
        )[:300],
        "headline_en": (
            f"{target_name}: App {app_status.get('score', '--')}/100, "
            f"Server {server_status.get('score', '--')}/100, Wallet risk {wallet_status.get('risk')}"
        )[:300],
        "app_risk_en": str(app_status.get("app_risk_en") or "")[:700],
        "app_risk_hi": str(app_status.get("app_risk_hi") or "")[:700],
        "server_risk_en": str(server_status.get("server_risk_en") or "")[:700],
        "server_risk_hi": str(server_status.get("server_risk_hi") or "")[:700],
        "wallet_risk_en": str(wallet_status.get("verdict_en") or "")[:900],
        "wallet_risk_hi": str(wallet_status.get("verdict_hi") or "")[:900],
        "overall_verdict_en": (
            "App, server and wallet signals were combined in one defensive pass. "
            "Prioritise critical auth-gate, cleartext and money-tamper findings before release."
        ),
        "overall_verdict_hi": (
            "App, server aur wallet signals ko ek defensive pass mein combine kiya gaya. "
            "Release se pehle critical auth-gate, cleartext aur money-tamper findings fix karein."
        ),
        "next_actions": [
            "Rotate any exposed keys and remove them from APK/JS bundles.",
            "Enforce server-side auth + ownership on wallet, withdraw, game and bonus routes.",
            "Recompute amount/currency server-side and reject client-trusted totals.",
            "Force HTTPS + certificate pinning for all financial API domains.",
            "Disable public Swagger/OpenAPI docs in production.",
        ][:5],
        "confidence_note": "Deterministic rule engine — no external AI call was used.",
    }


async def ai_unified_verdict(
    target_name: str,
    app_status: dict,
    server_status: dict,
    wallet_status: dict,
    findings: list[dict],
    api_keys: list[str] | None = None,
    model: str = "",
) -> dict:
    """Bilingual unified verdict via Gemini, with a deterministic fallback."""
    keys = [k.strip() for k in (api_keys or []) if k and k.strip()]
    if not keys:
        for name in (
            "GEMINI_API_KEY_1",
            "GEMINI_API_KEY_2",
            "GEMINI_API_KEY",
            "GEMINI_BACKUP_KEY_2",
            "GEMINI_BACKUP_KEY_3",
        ):
            v = os.environ.get(name, "").strip()
            if v:
                keys.append(v)
    fallback = _fallback_unified_verdict(target_name, app_status, server_status, wallet_status)
    if not keys:
        return fallback

    compact = [
        {
            "title": str(f.get("title_en", ""))[:150],
            "severity": str(f.get("severity", "")),
            "risk": str(f.get("attack_risk_hi") or f.get("attack_risk_en", ""))[:180],
        }
        for f in findings[:18]
    ]
    prompt = (
        "You are KavachScan's authorized defensive security brain. Return ONLY strict JSON, no markdown. "
        "Keys: headline_hi (<=18 words), headline_en (<=18 words), app_risk_en (<=70 words), "
        "app_risk_hi (Hinglish, <=70 words), server_risk_en (<=70 words), server_risk_hi (<=70 words), "
        "wallet_risk_en (<=80 words), wallet_risk_hi (Hinglish, <=80 words), "
        "overall_verdict_en (<=70 words), overall_verdict_hi (<=70 words), "
        "next_actions (max 5 short strings), confidence_note (<=15 words). "
        "Explicitly answer: (1) app-level MITM/token-theft risk, (2) server exposure/auth/CORS risk, "
        "(3) can an attacker intercept a token to withdraw funds or tamper unvalidated game payloads? "
        "Do not invent findings and never repeat secret values.\n"
        f"TARGET: {target_name[:220]}\n"
        f"APP_STATUS: {json.dumps(app_status, ensure_ascii=False)[:2500]}\n"
        f"SERVER_STATUS: {json.dumps(server_status, ensure_ascii=False)[:2500]}\n"
        f"WALLET_STATUS: {json.dumps(wallet_status, ensure_ascii=False)[:2500]}\n"
        f"FINDINGS_JSON: {json.dumps(compact, ensure_ascii=False)[:5000]}\n"
    )

    models = [model] if model else list(AI_MODELS)
    for mdl in models:
        url = AI_ENDPOINT.format(model=mdl)
        for key in keys[:2]:
            try:
                async with httpx.AsyncClient(timeout=14.0) as client:
                    resp = await client.post(
                        url,
                        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                        json={
                            "contents": [{"parts": [{"text": prompt}]}],
                            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1600},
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
                out = dict(fallback)
                for k in (
                    "headline_hi",
                    "headline_en",
                    "app_risk_en",
                    "app_risk_hi",
                    "server_risk_en",
                    "server_risk_hi",
                    "wallet_risk_en",
                    "wallet_risk_hi",
                    "overall_verdict_en",
                    "overall_verdict_hi",
                ):
                    if obj.get(k):
                        out[k] = str(obj[k])[:1200]
                if isinstance(obj.get("next_actions"), list):
                    out["next_actions"] = [str(a)[:220] for a in obj["next_actions"][:5]]
                out["engine"] = f"gemini:{mdl}"
                out["confidence_note"] = str(obj.get("confidence_note") or "AI-reviewed unified verdict")[:240]
                return out
            except Exception:
                continue
    return fallback


# ---------------------------------------------------------------------------
# Public orchestrator
# ---------------------------------------------------------------------------
async def run_unified_apk_and_server_audit(
    apk_bytes: bytes | None,
    filename: str,
    user_info: dict | None,
    authorized: bool = True,
    api_keys: list[str] | None = None,
    model: str | None = None,
    target_url: str = "",
) -> dict:
    """Run the chained APK -> server -> wallet audit with safe, read-only probes."""
    if not authorized:
        raise ValueError("Authorization confirmation required for unified audit")

    findings: list[dict] = []
    xray: dict = {}
    app_meta: dict = {"filename": filename, "size_bytes": len(apk_bytes or b"")}
    extracted_urls: list[str] = []
    flags: set[str] = set()
    run_results: list[dict] = []
    probe_results: list[dict] = []
    stages = [
        {"id": 1, "name": "APK & Manifest Scan", "status": "pending"},
        {"id": 2, "name": "Auto-Extract Backend Server URLs", "status": "pending"},
        {"id": 3, "name": "Live Server & Wallet/API Security Check", "status": "pending"},
        {"id": 4, "name": "Generate Unified Report", "status": "pending"},
    ]

    # Stage 1 — APK / manifest / DEX / strings.
    if apk_bytes:
        stages[0]["status"] = "running"
        apk = audit_apk_deep_agent(apk_bytes, filename or "target.apk")
        findings.extend(apk.get("findings") or [])
        xray = dict(apk.get("xray_modules") or {})
        extracted_urls = list(apk.get("extracted_urls") or [])
        flags |= set((apk.get("extra_telemetry") or {}).get("flags") or [])
        app_meta.update(
            {
                "sha256": hashlib.sha256(apk_bytes).hexdigest(),
                "size_mb": round(len(apk_bytes) / (1024 * 1024), 2),
            }
        )
        stages[0]["status"] = "completed"
    else:
        stages[0]["status"] = "skipped"

    # Stage 2 — auto-discovered backend origins.
    stages[1]["status"] = "running"
    origins = extract_backend_origins(extracted_urls, limit=3)
    if target_url:
        tu = normalize_url(target_url)
        try:
            parsed = urlparse(tu)
            host = (parsed.hostname or "").lower()
        except Exception:
            host = ""
        if host and not _host_ignored(host):
            if not any(o.get("host") == host for o in origins):
                origins.insert(
                    0,
                    {
                        "origin": f"{parsed.scheme}://{parsed.netloc}",
                        "host": host,
                        "cleartext_available": parsed.scheme == "http",
                        "prefers_https": parsed.scheme == "https",
                        "sample_paths": [parsed.path] if parsed.path and parsed.path != "/" else [],
                        "hits": 1,
                    },
                )
    stages[1]["status"] = "completed"

    # Stage 3a — chained live server deep crawl.
    stages[2]["status"] = "running"
    server_findings: list[dict] = []
    exposed_keys: list[dict] = []
    for entry in origins[:2]:
        origin = entry["origin"]
        allowed, _resolved, reason = is_public_target(normalize_url(origin))
        if not allowed:
            run_results.append(
                {
                    "origin": origin,
                    "scanned": False,
                    "reason": reason,
                    "findings": [],
                    "exposed_key_count": 0,
                }
            )
            continue
        try:
            deep = await run_one_click_deep_audit(
                origin,
                api_keys=api_keys,
                model=model or "",
                max_pages=4,
            )
        except Exception as exc:
            run_results.append(
                {
                    "origin": origin,
                    "scanned": False,
                    "reason": f"crawl error: {type(exc).__name__}",
                    "findings": [],
                    "exposed_key_count": 0,
                }
            )
            continue
        chunk = []
        for f in deep.get("findings") or []:
            item = dict(f)
            item["unified_source_origin"] = origin
            chunk.append(item)
        server_findings.extend(chunk)
        exposed_keys.extend(deep.get("exposed_keys") or [])
        flags |= set((deep.get("extra_telemetry") or {}).get("flags") or [])
        crawl = deep.get("crawl_stats") or {}
        run_results.append(
            {
                "origin": origin,
                "scanned": True,
                "reason": "",
                "findings": chunk,
                "exposed_key_count": len(deep.get("exposed_keys") or []),
                "visited_pages": int(crawl.get("visited_pages") or 0),
            }
        )

    findings.extend(server_findings)

    # Stage 3b — safe wallet / game-logic read-only probes.
    for entry in origins[:3]:
        ok, _resolved, _reason = is_public_target(normalize_url(entry["origin"]))
        if not ok:
            continue
        try:
            probe = await asyncio.wait_for(_probe_origin(entry), timeout=45)
            probe_results.append(probe)
            flags |= probe["flags"]
            if probe.get("cleartext") and probe.get("has_money_surface"):
                flags.add("wallet_cleartext")
        except Exception:
            continue

    # Cleartext/pinning signals from the APK itself.
    app_flag_text = " ".join(
        str(v).lower()
        for v in (xray.get("reverse_engineering") or {}).get("manifest_flags") or []
    )
    has_wallet_surface = any(
        any(seg in str(u).lower() for seg in MONEY_FLOW_SEGMENTS) for u in extracted_urls
    ) or any(r.get("money_flow_endpoints") for r in probe_results)
    if has_wallet_surface:
        wallet_urls = [
            str(u).lower()
            for u in extracted_urls
            if any(seg in str(u).lower() for seg in MONEY_FLOW_SEGMENTS)
        ]
        if (
            "cleartext" in app_flag_text
            or any(u.startswith("http://") for u in wallet_urls)
            or any(
                "cleartext" in str(f.get("title_en", "")).lower() for f in findings
            )
        ):
            flags.add("wallet_cleartext")
        rev = xray.get("reverse_engineering") or {}
        if rev.get("dex_files") and rev.get("ssl_pinning_present") is False:
            flags.add("wallet_no_pinning")
        # CHK-1028 / CHK-1029 — exported components and debuggable/ADB-backup
        # only become wallet risk when the app actually talks to money APIs.
        if "exported components" in app_flag_text:
            flags.add("wallet_exported_components")
        if "debuggable=true" in app_flag_text or "allowbackup=true" in app_flag_text:
            flags.add("wallet_debug_backup")

    wallet = _wallet_status(flags, {}, probe_results, origins)
    wallet_findings = _wallet_findings(flags, wallet, origins)
    findings.extend(wallet_findings)
    findings = _dedupe_findings(findings)
    exposed_keys = collect_exposed_keys(findings) or exposed_keys

    app_status = _app_status(findings, xray, filename, app_meta.get("sha256", ""))
    app_status["applicable"] = bool(apk_bytes)
    server_status = _server_status(origins, run_results, exposed_keys)
    wallet_status = _wallet_status(flags, app_status, probe_results, origins)
    wallet_status["score"] = 100 if wallet_status["risk"] in ("LOW", "NOT_APPLICABLE") else (
        55 if wallet_status["risk"] == "HIGH" else (70 if wallet_status["risk"] == "MEDIUM-HIGH" else 85)
    )
    wallet_status["grade"] = _grade(int(wallet_status["score"]))

    target_name = filename or target_url or "unified-target"
    verdict = await ai_unified_verdict(
        target_name,
        app_status,
        server_status,
        wallet_status,
        findings,
        api_keys=api_keys,
        model=model or "",
    )
    stages[2]["status"] = "completed"
    stages[3]["status"] = "completed"

    crawl_stats = {
        "mode": "unified",
        "origins_discovered": len(origins),
        "servers_scanned": sum(1 for r in run_results if r.get("scanned")),
        "server_findings": len(server_findings),
        "wallet_probes": sum(len(p.get("probes") or []) for p in probe_results),
        "wallet_findings": len(wallet_findings),
    }

    return {
        "ok": True,
        "unified_chain_audit": True,
        "target_name": target_name,
        "stages": stages,
        "app_security_status": app_status,
        "server_security_status": server_status,
        "wallet_security_status": wallet_status,
        "discovered_backend_origins": origins,
        "findings": findings,
        "xray_modules": xray,
        "extra_telemetry": {
            "flags": sorted(flags),
            "is_apk": bool(apk_bytes),
            "unified": True,
        },
        "exposed_keys": exposed_keys,
        "ai_summary": verdict,
        "crawl_stats": crawl_stats,
        "extracted_urls": extracted_urls[:60],
        "file_metadata": app_meta,
        "is_apk": bool(apk_bytes),
        "generated_at": datetime.utcnow().isoformat(),
    }
