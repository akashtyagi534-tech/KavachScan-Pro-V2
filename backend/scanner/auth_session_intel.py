"""KavachScan Pro Max - v5.9.0 authorized auth/session intelligence helpers.

Additive module. It turns an authorized OTP/login/guest probe result into:
  * an executive auth-readiness score with blockers and next actions,
  * a safe JWT claims preview (payload only, signature never inspected),
  * a route-family breakdown of every probed auth endpoint,
  * a device-registration / signature-header hint library,
  * a bilingual step-by-step auth playbook and timeline.

No network access and no token storage: callers pass an already-masked probe
result from ``direct_api_authenticator``.
"""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

# Header names commonly enforced by mobile/gaming backends before OTP/login.
SIGNATURE_HEADER_LIBRARY = (
    {
        "header": "sign / signature",
        "why": "HMAC of the canonical request body + timestamp.",
        "capture": "Live App Traffic Capture se genuine signed request reuse karo.",
    },
    {
        "header": "X-Sign / X-Signature",
        "why": "Per-request signature bound to body and nonce.",
        "capture": "Replay a captured request and diff only the OTP field.",
    },
    {
        "header": "device_id / deviceId",
        "why": "Registered device binding required before SMS is issued.",
        "capture": "Guest / Device Token mode se device registration karo.",
    },
    {
        "header": "nonce + timestamp",
        "why": "Replay protection; stale requests are rejected with 400/401.",
        "capture": "Use a fresh captured request within its validity window.",
    },
    {
        "header": "app_id / client_id / channel",
        "why": "Backend rejects unknown mobile app clients.",
        "capture": "Copy the app_id and channel headers from the captured app request.",
    },
    {
        "header": "X-Request-Id / traceparent",
        "why": "Gateway correlation id may be mandatory.",
        "capture": "Generate a UUIDv4 per request or reuse the captured value.",
    },
    {
        "header": "Authorization: Bearer <guest token>",
        "why": "Some OTP routes require a guest session first.",
        "capture": "Run Guest / Device Token mode, then retry Send OTP with that token.",
    },
)

DEVICE_TEMPLATES = (
    {
        "platform": "Android",
        "route_hints": ["/api/auth/guest", "/api/v1/guest/login", "/api/v2/account/guest"],
        "body": {
            "device_id": "<uuid-or-android-id>",
            "platform": "android",
            "app_version": "5.9.0",
            "os_version": "14",
            "model": "Pixel 7",
        },
        "notes": "Use the authorized test device only; keep the device_id stable for the run.",
    },
    {
        "platform": "iOS",
        "route_hints": ["/api/auth/guest", "/api/user/guestLogin", "/api/v2/guest"],
        "body": {
            "device_id": "<idfv>",
            "platform": "ios",
            "app_version": "5.9.0",
            "os_version": "17.4",
            "model": "iPhone15,2",
        },
        "notes": "IDFV is app-scoped; a fresh simulator install produces a new identity.",
    },
)

_AUTH_ROUTE_FAMILIES = (
    ("guest", ("guest", "device", "visitor", "anonymous", "tourist", "init")),
    ("otp_send", ("send-otp", "sendotp", "otp/send", "sms/send", "sendcode", "send_code")),
    ("otp_verify", ("verify-otp", "verifyotp", "otp/verify", "verify_code", "loginbycode")),
    ("password_login", ("password", "passwd", "signin", "login")),
    ("session", ("refresh", "token", "session", "logout")),
)


def _route_family(route: str) -> str:
    low = (route or "").lower()
    for family, needles in _AUTH_ROUTE_FAMILIES:
        if any(needle in low for needle in needles):
            return family
    return "other"


def route_family_breakdown(routes) -> dict:
    """Group probed auth routes into guest / otp_send / otp_verify / login buckets."""
    buckets: dict[str, list[str]] = {}
    for item in routes or []:
        if isinstance(item, dict):
            url = str(item.get("url") or "")
        else:
            url = str(item or "")
        if not url:
            continue
        family = _route_family(url)
        buckets.setdefault(family, [])
        if url not in buckets[family]:
            buckets[family].append(url)
    return {
        "families": {name: len(urls) for name, urls in buckets.items()},
        "routes_by_family": buckets,
        "auth_route_total": sum(len(urls) for urls in buckets.values()),
    }


def _decode_jwt_payload(token: str) -> dict:
    parts = (token or "").split(".")
    if len(parts) != 3:
        return {}
    payload = parts[1]
    padding = "=" * (-len(payload) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload + padding)
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def token_claims_preview(token: str) -> dict:
    """Inspect JWT claims locally without verifying or exposing the token."""
    if not token:
        return {"is_jwt": False, "claims": {}, "expired": None, "findings": []}
    claims = _decode_jwt_payload(token)
    if not claims:
        return {
            "is_jwt": False,
            "claims": {},
            "expired": None,
            "findings": ["Token is opaque (not a decodable JWT); store/rotate it server-side."],
        }
    safe_keys = (
        "iss", "aud", "sub", "exp", "iat", "nbf", "jti", "role", "roles",
        "scope", "scopes", "uid", "user_id", "tenant", "plan", "is_admin",
    )
    safe = {}
    for key in safe_keys:
        if key in claims:
            value = claims[key]
            if key in ("sub", "uid", "user_id") and isinstance(value, str) and len(value) > 6:
                value = value[:3] + "***" + value[-2:]
            safe[key] = value
    now = int(time.time())
    exp = claims.get("exp")
    expired = None
    seconds_left = None
    if isinstance(exp, (int, float)):
        expired = exp < now
        seconds_left = int(exp - now)
    findings = []
    if expired:
        findings.append("Token is already expired — capture a fresh authorized session.")
    alg = ""
    header = (token or "").split(".", 1)[0]
    try:
        header_json = json.loads(
            base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)).decode("utf-8")
        )
        alg = str(header_json.get("alg") or "")
    except Exception:
        alg = ""
    if alg.lower() == "none":
        findings.append("Token uses alg=none; server-side signature verification is missing.")
    if isinstance(seconds_left, int) and 0 <= seconds_left < 600:
        findings.append("Token expires in under 10 minutes; expect mid-run session loss.")
    if claims.get("is_admin") is True or claims.get("role") in ("admin", "superadmin"):
        findings.append("Token carries an admin claim — verify server-side role checks.")
    if "aud" not in claims:
        findings.append("No audience (aud) claim; token may be replayable across services.")
    return {
        "is_jwt": True,
        "alg": alg,
        "claims": safe,
        "expired": expired,
        "seconds_to_expiry": seconds_left,
        "findings": findings[:6],
    }


def _blockers(result: dict) -> list[str]:
    blockers: list[str] = []
    for hint in result.get("signature_hints") or []:
        text = str(hint).strip()
        if text and text not in blockers:
            blockers.append(text)
    for route in result.get("probed_routes_summary") or []:
        if not isinstance(route, dict):
            continue
        category = str(route.get("category") or "")
        message = str(route.get("server_message") or "").strip()
        if category == "rejected" and message:
            text = f"Server rejected a route: {message[:120]}"
            if text not in blockers:
                blockers.append(text)
    if not result.get("login_success") and not blockers:
        blockers.append("No route returned a session token with the current payload set.")
    return blockers[:8]


def build_auth_readiness(result: dict, mode: str = "") -> dict:
    """Score an authorized auth probe 0-100 and explain what to do next."""
    result = result or {}
    score = 25
    if result.get("target_url"):
        score += 5
    if (result.get("probed_count") or 0) > 0:
        score += 10
    if result.get("extracted_routes_used"):
        score += 8
    if (result.get("static_html_filtered") or 0) > 0:
        score += 5  # guard working as intended
    if result.get("login_success"):
        score += 40
        if str(result.get("token_source") or "") not in ("", "none"):
            score += 5
        if result.get("before_balance") is not None:
            score += 5
    blockers = _blockers(result)
    body = result.get("json_response")
    acked = False
    if isinstance(body, dict):
        for key in ("success", "sent", "ok", "is_success"):
            if body.get(key) is True:
                acked = True
                break
        if not acked:
            for key in ("message", "msg", "status", "code"):
                value = body.get(key)
                if isinstance(value, str) and any(
                    word in value.lower() for word in ("sent", "success", "ok", "otp")
                ):
                    acked = True
                    break
                if key == "code" and value in (0, "0", 200, "200"):
                    acked = True
                    break
    otp_ready = bool(result.get("otp_leaked_in_response")) or (
        200 <= int(result.get("http_status") or 0) < 300 and acked
    )
    if mode == "otp_send" and otp_ready:
        score += 20
        if result.get("otp_leaked_in_response"):
            score += 10
    score -= min(len(blockers) * 3, 15)
    score = max(0, min(100, score))
    if result.get("login_success"):
        verdict = "SESSION_READY"
        blockers = []
        headline_en = "An authorized session token was captured; the live lab can run authenticated checks."
        headline_hi = "Authorized session token mil gaya; live lab authenticated checks chala sakta hai."
    elif mode == "otp_send" and otp_ready:
        verdict = "OTP_FLOW_READY"
        headline_en = "An OTP route accepted the authorized test number; complete the 2-step login next."
        headline_hi = "OTP route ne authorized test number accept kiya; ab 2-step login complete karo."
    elif blockers:
        verdict = "NEEDS_CAPTURE"
        headline_en = "The backend gated the request; use the captured app request or guest mode."
        headline_hi = "Backend ne request gate kar di; captured app request ya guest mode use karo."
    else:
        verdict = "PARTIAL"
        headline_en = "Some routes responded but no session token was issued."
        headline_hi = "Kuch routes respond kiye, par session token nahi mila."
    actions: list[str] = []
    if verdict == "OTP_FLOW_READY":
        actions.append("OTP route is live — enter the received/leaked OTP and run Verify & Auto-Fill.")
        actions.append("Confirm the same OTP cannot be replayed after a successful login.")
    if verdict == "SESSION_READY":
        actions.append("Run the 16-check practical lab and the Client Audit console with this token.")
        actions.append("Confirm logout/refresh revokes the same token before reporting it as protected.")
    else:
        actions.append("Try the Guest / Device Token mode to obtain an immediate test session.")
        actions.append("Start Live App Traffic Capture, log in once, and replay the genuine signed request.")
        if any("country_code" in b.lower() or "payload" in b.lower() for b in blockers):
            actions.append("Retry with the +91 / nested `data` payload variant.")
    family = route_family_breakdown(result.get("probed_routes_summary") or [])
    return {
        "engine": "kavach-auth-session-intel-v5.9.0",
        "mode": mode or result.get("login_mode") or "unknown",
        "readiness_score": score,
        "verdict": verdict,
        "headline_en": headline_en,
        "headline_hi": headline_hi,
        "blockers": blockers,
        "next_actions": actions,
        "route_families": family["families"],
        "auth_route_total": family["auth_route_total"],
        "token_claims": token_claims_preview(result.get("auth_token") or ""),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def build_auth_playbook(readiness: dict) -> dict:
    """Bilingual operator playbook derived from the readiness verdict."""
    verdict = (readiness or {}).get("verdict")
    steps_en: list[str] = []
    steps_hi: list[str] = []
    if verdict == "SESSION_READY":
        steps_en = [
            "1. Token captured — keep it in memory only; never paste it into reports.",
            "2. Run IDOR, state-sequence and cache/proxy checks with this session.",
            "3. Call logout, then replay the token to prove server-side revocation.",
            "4. Export the PoC PDF with masked evidence only.",
        ]
        steps_hi = [
            "1. Token mil gaya — sirf memory me rakho; report me raw token mat daalo.",
            "2. Is session se IDOR, state-sequence aur cache/proxy checks chalao.",
            "3. Logout call karke token replay karo — server-side revocation proof.",
            "4. Sirf masked evidence ke saath PoC PDF export karo.",
        ]
    else:
        steps_en = [
            "1. Open Live App Traffic Capture and log into the authorized test account once.",
            "2. Replay the captured signed request; change only the OTP/phone field.",
            "3. If SMS is gated, run Guest / Device Token mode for a test session.",
            "4. Review Probed Routes for 404 vs 4xx and follow the signature hints.",
        ]
        steps_hi = [
            "1. Live App Traffic Capture kholo aur authorized test account me ek baar login karo.",
            "2. Captured signed request replay karo; sirf OTP/phone field badlo.",
            "3. SMS gated hai to Guest / Device Token mode se test session lo.",
            "4. Probed Routes me 404 vs 4xx dekho aur signature hints follow karo.",
        ]
    return {
        "verdict": verdict or "UNKNOWN",
        "steps_en": steps_en,
        "steps_hi": steps_hi,
        "evidence_rule_en": "Store only masked tokens, HTTP status and route paths in the audit trail.",
        "evidence_rule_hi": "Audit trail me sirf masked token, HTTP status aur route path store karo.",
    }


def build_device_templates() -> list[dict]:
    """Safe device-registration templates for authorized guest-session capture."""
    return [dict(item) for item in DEVICE_TEMPLATES]


def build_signature_hint_library() -> list[dict]:
    return [dict(item) for item in SIGNATURE_HEADER_LIBRARY]


def build_auth_timeline(result: dict) -> list[dict]:
    """Ordered discover -> probe -> token -> balance -> verify timeline."""
    result = result or {}
    stages = [
        ("route_discovery", bool(result.get("extracted_routes_used")), "APK/Web routes resolved first"),
        ("payload_variants", (result.get("probed_count") or 0) > 1, "+91 / nested / flat variants tested"),
        ("http_probe", bool(result.get("probed_routes_summary")), "Per-route HTTP status collected"),
        ("token_capture", bool(result.get("login_success")), "Authorized session token issued"),
        ("balance_read", result.get("before_balance") is not None, "Wallet balance auto-filled"),
        ("static_html_guard", (result.get("static_html_filtered") or 0) >= 0, "Static HTML-200 ignored"),
    ]
    out = []
    for key, ok, label in stages:
        out.append({"stage": key, "done": bool(ok), "label_en": label})
    return out
