"""v5.0.0 - additive live app route discovery for the auto-capture suite.

This module is intentionally side-effect free apart from the explicitly
authorized, read-only probes it performs. It never sends money actions; it only
maps which API routes are live and whether they are JSON/auth-gated. The actual
amount-tamper proof still runs through `run_all_in_one_tamper_poc` behind the
explicit `authorized_test_account=True` guard.

Design notes:
  * Static HTML-200 pages are never reported as live JSON APIs.
  * SDK / CDN / documentation hosts are filtered before any probe.
  * Probes are GET/HEAD only, timeout-bound and capped to a small budget.
"""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlparse

import httpx

from scanner.api_tamper_verifier import (
    AUTO_EXTRACT_IGNORE_SUFFIXES,
    EXTRA_NOISE_SUFFIXES,
    build_auto_fill_tamper_config,
)
from scanner.web_auditor import is_public_target

# Common API prefixes worth probing on an extracted origin.
COMMON_API_PATHS = (
    "/api/v1",
    "/api",
    "/v1",
    "/app",
    "/h5",
    "/api/user/info",
    "/api/user/me",
    "/api/user/profile",
    "/api/wallet/balance",
    "/api/wallet",
    "/api/wallet/info",
    "/api/recharge/create",
    "/api/recharge",
    "/api/pay/create",
    "/api/game/list",
    "/api/game/result",
    "/api/order/list",
    "/api/login",
    "/api/auth/login",
    "/api/config",
    "/api/health",
    "/login",
    "/signin",
)

PAYMENT_HINTS = (
    "recharge", "deposit", "credit", "createorder", "create-order", "order",
    "claim", "bonus", "withdraw", "payout", "pay", "topup", "top-up",
)
WALLET_HINTS = ("wallet", "balance", "userinfo", "user-info", "profile", "coins", "points")
LOGIN_HINTS = ("login", "signin", "sign-in", "auth", "h5", "#/login", "otp")
GAME_HINTS = ("game", "spin", "bet", "result", "leaderboard")

ROUTE_HINTS = PAYMENT_HINTS + WALLET_HINTS + LOGIN_HINTS + GAME_HINTS + ("api", "v1", "v2", "v3")

STATIC_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".map", ".xml", ".txt", ".pdf",
)

LEGAL_HOST_SUFFIXES = tuple(AUTO_EXTRACT_IGNORE_SUFFIXES) + tuple(EXTRA_NOISE_SUFFIXES)

KIND_PRIORITY = {"payment": 0, "wallet": 1, "login": 2, "game": 3, "api": 4}


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def _is_noise_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return True
    return any(h == suffix or h.endswith("." + suffix) for suffix in LEGAL_HOST_SUFFIXES)


def _origin_of(url: str) -> str:
    try:
        parsed = urlparse(url if "://" in url else f"https://{url}")
    except Exception:
        return ""
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _is_local_host(host: str) -> bool:
    h = (host or "").lower()
    if h in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return True
    if h.startswith("192.168.") or h.startswith("10."):
        return True
    parts = h.split(".")
    try:
        return len(parts) == 4 and parts[0] == "172" and 16 <= int(parts[1]) <= 31
    except (TypeError, ValueError):
        return False


def _normalize_origin(raw: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = f"https://{text}"
    origin = _origin_of(text)
    if not origin:
        return ""
    scheme, netloc = origin.split("://", 1)
    if scheme == "http" and not _is_local_host(_host_of(origin)):
        origin = f"https://{netloc}"
    return origin.rstrip("/")


def _normalize_route(raw: str) -> str:
    text = (raw or "").strip().strip("'\"`")
    if not text:
        return ""
    text = text.split("#")[0] if text.startswith("http") else text
    if "://" in text:
        try:
            parsed = urlparse(text)
            text = parsed.path or ""
            if parsed.query:
                text += f"?{parsed.query}"
        except Exception:
            return ""
    if not text.startswith("/"):
        text = "/" + text
    text = text.split("?")[0].split("#")[0]
    if len(text) > 160 or text in ("/", ""):
        return ""
    low = text.lower()
    if any(low.endswith(ext) for ext in STATIC_EXTENSIONS):
        return ""
    if "{" in text or "}" in text or "<" in text or ">" in text:
        return ""
    return text


def _is_apiish_route(route: str) -> bool:
    low = route.lower()
    return any(hint in low for hint in ROUTE_HINTS)


def _classify(url: str) -> str:
    low = (url or "").lower()
    if any(hint in low for hint in PAYMENT_HINTS):
        return "payment"
    if any(hint in low for hint in WALLET_HINTS):
        return "wallet"
    if any(hint in low for hint in LOGIN_HINTS):
        return "login"
    if any(hint in low for hint in GAME_HINTS):
        return "game"
    return "api"


def _json_like(resp: httpx.Response) -> bool:
    ctype = (resp.headers.get("content-type") or "").lower()
    if "json" in ctype:
        return True
    body = (resp.text or "").lstrip()[:400]
    return body.startswith("{") or body.startswith("[")


def _html_like(resp: httpx.Response) -> bool:
    ctype = (resp.headers.get("content-type") or "").lower()
    if "html" in ctype:
        return True
    body = (resp.text or "").lstrip()[:200].lower()
    return body.startswith("<!doctype") or body.startswith("<html") or "<head" in body


def _status_is_ok(status: int) -> bool:
    return 200 <= status < 300


async def _probe_one(
    client: httpx.AsyncClient,
    url: str,
    sem: asyncio.Semaphore,
    token: str,
) -> dict:
    headers = {
        "Accept": "application/json, text/plain, */*",
        "User-Agent": "KavachScan-Pro/5.5.0 authorized-test-discovery",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    async with sem:
        try:
            resp = await client.get(url, headers=headers)
        except Exception as exc:
            return {"url": url, "probed": True, "status": 0, "error": type(exc).__name__}
    status = int(resp.status_code or 0)
    json_like = _json_like(resp)
    html_like = _html_like(resp)
    kind = _classify(url)
    out = {
        "url": url,
        "probed": True,
        "method": "GET",
        "status": status,
        "content_type": (resp.headers.get("content-type") or "")[:80],
        "json": json_like,
        "html": html_like,
        "kind": kind,
    }
    out["verified"] = False
    out["static_html"] = False
    out["auth_gated"] = False
    out["method_restricted"] = False
    if status == 405:
        out["verified"] = True
        out["method_restricted"] = True
    elif status in (401, 403) and (json_like or kind in ("payment", "wallet", "login")):
        out["verified"] = True
        out["auth_gated"] = True
    elif _status_is_ok(status) and json_like:
        out["verified"] = True
    elif _status_is_ok(status) and html_like and kind != "login":
        out["static_html"] = True
    return out


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.strip().rstrip("/") or item.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(item.strip())
    return out


def _pick(endpoints: list[dict], kind: str, needle: str = "") -> str:
    rows = [e for e in endpoints if e.get("kind") == kind and e.get("verified")]
    if needle:
        rows = [e for e in rows if needle in e["url"].lower()] or rows
    rows.sort(key=lambda e: (0 if _status_is_ok(e.get("status") or 0) else 1, len(e["url"])))
    return rows[0]["url"] if rows else ""


def _candidate_routes(relative_paths: list[str], urls: list[str]) -> list[str]:
    routes: list[str] = []
    for raw in relative_paths or []:
        route = _normalize_route(raw)
        if route:
            routes.append(route)
    for raw in urls or []:
        text = (raw or "").strip()
        if "://" not in text:
            route = _normalize_route(text)
            if route and _is_apiish_route(route):
                routes.append(route)
            continue
        try:
            parsed = urlparse(text)
        except Exception:
            continue
        path = parsed.path or ""
        if path and _is_apiish_route(path):
            routes.append(path)
        low = text.lower()
        if "#/" in low:
            frag = "/" + low.split("#/", 1)[1]
            if _is_apiish_route(frag):
                routes.append(frag)
    for route in COMMON_API_PATHS:
        routes.append(route)
    # Explicit relative paths first, then API-ish extracted routes, then defaults.
    explicit = [_normalize_route(r) for r in (relative_paths or [])]
    explicit = [r for r in explicit if r]
    ordered = _dedupe(explicit + routes)
    return ordered


async def discover_app_endpoints(
    target_url: str = "",
    urls: list[str] | None = None,
    relative_paths: list[str] | None = None,
    auth_token: str = "",
    max_origins: int = 3,
    max_paths: int = 24,
    probe_budget: int = 72,
) -> dict:
    """Probe candidate origins/routes and return only verified live endpoints."""
    started = time.time()
    urls = [str(u).strip() for u in (urls or []) if str(u).strip()]
    relative_paths = [str(p).strip() for p in (relative_paths or []) if str(p).strip()]
    token = (auth_token or "").strip()

    origin_candidates: list[str] = []
    if (target_url or "").strip():
        origin_candidates.append(_normalize_origin(target_url))
    for raw in urls:
        if "://" in raw:
            origin_candidates.append(_normalize_origin(raw))
    origin_candidates = _dedupe([o for o in origin_candidates if o])

    allowed_origins: list[str] = []
    blocked_origins: list[dict] = []
    for origin in origin_candidates:
        host = _host_of(origin)
        if not host or _is_noise_host(host):
            blocked_origins.append({"origin": origin, "reason": "sdk_or_noise_host"})
            continue
        allowed, resolved, reason = is_public_target(origin)
        if not allowed:
            blocked_origins.append({"origin": origin, "reason": reason or "not_public"})
            continue
        allowed_origins.append(origin)
        if len(allowed_origins) >= max(1, max_origins):
            break

    if not allowed_origins:
        raise ValueError(
            "No public, non-noise origin found. Provide a real backend/game domain."
        )

    routes = _candidate_routes(relative_paths, urls)[: max(1, max_paths)]
    candidates: list[str] = []
    for origin in allowed_origins:
        for route in routes:
            candidates.append(origin + route)
            if len(candidates) >= probe_budget:
                break
        if len(candidates) >= probe_budget:
            break

    sem = asyncio.Semaphore(8)
    timeout = httpx.Timeout(6.0, connect=4.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        results = await asyncio.gather(
            *[_probe_one(client, url, sem, token) for url in candidates]
        )

    verified = [r for r in results if r.get("verified")]
    verified.sort(
        key=lambda r: (
            KIND_PRIORITY.get(r.get("kind") or "api", 9),
            0 if _status_is_ok(r.get("status") or 0) else 1,
            len(r.get("url") or ""),
        )
    )
    static_html = [r for r in results if r.get("static_html")]
    login_pages: list[str] = []
    for r in results:
        if r.get("kind") == "login" and _status_is_ok(r.get("status") or 0) and r.get("html"):
            login_pages.append(r["url"])
    for raw in urls:
        low = raw.lower()
        if any(hint in low for hint in ("/login", "/signin", "#/login", "/h5/login")):
            login_pages.append(raw)
    login_pages = _dedupe(login_pages)[:10]

    verified_urls = _dedupe([r["url"] for r in verified])
    primary_origin = allowed_origins[0]

    auto_fill = await build_auto_fill_tamper_config(
        urls=verified_urls,
        endpoints=verified_urls,
        origins=[primary_origin],
        run_precheck=False,
    )

    suggested_txn = (
        _pick(verified, "payment")
        or _pick(verified, "wallet", "wallet")
        or auto_fill.get("suggested_transaction_url")
        or primary_origin
    )
    suggested_balance = (
        _pick(verified, "wallet", "balance")
        or _pick(verified, "wallet")
        or auto_fill.get("suggested_balance_url")
        or ""
    )
    suggested_login = login_pages[0] if login_pages else ""

    return {
        "ok": True,
        "authorized": True,
        "target_url": target_url,
        "origins": allowed_origins,
        "blocked_origins": blocked_origins[:10],
        "relative_routes_used": routes,
        "probed_count": len(candidates),
        "verified_count": len(verified_urls),
        "verified_endpoints": verified[:40],
        "verified_urls": verified_urls[:40],
        "login_pages": login_pages,
        "static_html_ignored_count": len(static_html),
        "primary_origin": primary_origin,
        "suggested_transaction_url": suggested_txn,
        "suggested_balance_url": suggested_balance,
        "suggested_login_url": suggested_login,
        "suggested_method": "POST",
        "suggested_payload": {"amount": 10},
        "auto_fill_tamper_config": auto_fill,
        "duration_ms": int((time.time() - started) * 1000),
        "safety": {
            "read_only_probes": True,
            "static_html_200_rejected": True,
            "money_actions_sent": 0,
            "authorized_test_account_required_for_tamper": True,
        },
    }
