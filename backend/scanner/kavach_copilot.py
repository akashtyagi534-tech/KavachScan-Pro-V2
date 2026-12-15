"""Kavach-Copilot AI v5.5.0 - ultra-fast Hinglish security brain.

Routes preferentially through the 5-provider AI Key Vault:
    groq -> cerebras -> gemini -> openrouter -> mistral

If no key is configured (or every provider fails), a deterministic rule-based
advisor still answers in natural Hinglish and recommends the next practical
check, so the client demo never dead-ends.
"""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime

from scanner.ai_key_vault import call_provider, get_active_keys

COPILOT_VERSION = "5.5.0"
PROVIDER_ORDER = ("groq", "cerebras", "gemini", "openrouter", "mistral")
PROVIDER_SPEED_LABEL = {
    "groq": "Groq LPU (fastest)",
    "cerebras": "Cerebras WSE (ultra-fast)",
    "gemini": "Google Gemini Flash",
    "openrouter": "OpenRouter",
    "mistral": "Mistral Small",
}

PRACTICAL_LABELS: dict[str, str] = {
    "wallet_amount_tamper": "Wallet ₹10 → ₹500 Amount Tamper",
    "negative_amount_tamper": "Negative Amount (-₹500) Tamper",
    "float_precision_tamper": "Float Precision (₹0.0001) Overflow",
    "race_condition_burst": "Race Condition 5-Request Burst",
    "webhook_signature_spoof": "Unsigned Payment Webhook Spoof",
    "http_param_pollution": "HTTP Parameter Pollution / Type Confusion",
    "mass_assignment_admin": "Mass Assignment (role=admin)",
    "idor_user_swap": "IDOR Adjacent user_id Access",
    "otp_response_leak": "OTP Response Leak",
    "otp_weak_backdoor": "Weak OTP Backdoor (0000/1234/123456)",
    "otp_rate_limit": "OTP Rate Limit / Lockout",
    "jwt_alg_none_tamper": "JWT alg=none / Bad Signature",
    "refresh_token_reuse": "Post-Logout Refresh Token Reuse",
    "cors_credential_leak": "CORS Credential Reflection",
    "sensitive_file_exposure": "Sensitive File Exposure (.env/.git)",
    "unauth_replay": "Unauthenticated + Replay Guard",
}

DEFAULT_ORDER = (
    "wallet_amount_tamper",
    "negative_amount_tamper",
    "otp_response_leak",
    "otp_weak_backdoor",
    "otp_rate_limit",
    "jwt_alg_none_tamper",
    "idor_user_swap",
    "mass_assignment_admin",
    "http_param_pollution",
    "race_condition_burst",
    "webhook_signature_spoof",
    "refresh_token_reuse",
    "cors_credential_leak",
    "sensitive_file_exposure",
    "float_precision_tamper",
    "unauth_replay",
)

NEXT_AFTER: dict[str, str] = {
    "wallet_amount_tamper": "race_condition_burst",
    "negative_amount_tamper": "float_precision_tamper",
    "float_precision_tamper": "wallet_amount_tamper",
    "race_condition_burst": "unauth_replay",
    "webhook_signature_spoof": "http_param_pollution",
    "http_param_pollution": "mass_assignment_admin",
    "mass_assignment_admin": "idor_user_swap",
    "idor_user_swap": "jwt_alg_none_tamper",
    "otp_response_leak": "otp_weak_backdoor",
    "otp_weak_backdoor": "otp_rate_limit",
    "otp_rate_limit": "refresh_token_reuse",
    "jwt_alg_none_tamper": "refresh_token_reuse",
    "refresh_token_reuse": "cors_credential_leak",
    "cors_credential_leak": "sensitive_file_exposure",
    "sensitive_file_exposure": "webhook_signature_spoof",
    "unauth_replay": "idor_user_swap",
}

CHECK_REASONS_HI: dict[str, str] = {
    "wallet_amount_tamper": "Pehle live balance aur ₹10 → ₹500 credit proof dekho; yahi root business-logic signal hai.",
    "negative_amount_tamper": "Negative amount se debit-validation bypass hota hai — wallet credit ke turant baad ye test karo.",
    "float_precision_tamper": "₹0.0001 jaise micro-amount se rounding/ledger overflow pakda jata hai.",
    "race_condition_burst": "Agar single request protected hai, 5 parallel requests se double-credit race check karo.",
    "webhook_signature_spoof": "Payment gateway callback bina HMAC ke accept ho raha ho to seedha credit fraud banta hai.",
    "http_param_pollution": "Duplicate `amount` ya object-type amount se parser confusion check hota hai.",
    "mass_assignment_admin": "Profile/update route par role=admin aur is_vip=true bhej kar privilege escalation dekho.",
    "idor_user_swap": "Agar balance/credit expose hua hai to adjacent user_id access (IDOR) next highest impact hai.",
    "otp_response_leak": "OTP response me leak ho raha ho to account takeover chain ka pehla step clear hai.",
    "otp_weak_backdoor": "0000/1234/123456 default OTP authorized test account par try karo.",
    "otp_rate_limit": "Agar weak OTP blocked hai to 5 rapid invalid attempts se lockout/429 verify karo.",
    "jwt_alg_none_tamper": "Token-based route par alg=none aur bad-signature forge karke signature verification test karo.",
    "refresh_token_reuse": "Logout ke baad purana token replay karke session revocation check karo.",
    "cors_credential_leak": "Origin: https://evil.com reflect ho raha ho to cross-site credential theft possible hai.",
    "sensitive_file_exposure": "`.env` / `.git/config` / firebase.json expose ho to secrets aur source leak ka direct risk hai.",
    "unauth_replay": "Bina auth header aur duplicate submit se authz + idempotency guard dono check hote hain.",
}

CHECK_REASONS_EN: dict[str, str] = {
    "wallet_amount_tamper": "Start with the live ₹10 → ₹500 balance proof; it is the root business-logic signal.",
    "negative_amount_tamper": "Negative values bypass debit validation — run this right after a wallet credit probe.",
    "float_precision_tamper": "Micro-amounts like ₹0.0001 expose rounding and ledger overflow bugs.",
    "race_condition_burst": "If a single request is protected, 5 parallel requests test double-credit races.",
    "webhook_signature_spoof": "A payment callback accepted without HMAC is direct credit fraud.",
    "http_param_pollution": "Duplicate `amount` keys or object-typed amounts expose parser confusion.",
    "mass_assignment_admin": "Send role=admin and is_vip=true to profile/update routes to test privilege escalation.",
    "idor_user_swap": "If balance data is exposed, adjacent user_id access (IDOR) is the next highest impact.",
    "otp_response_leak": "An OTP in the response is the first step of an account-takeover chain.",
    "otp_weak_backdoor": "Try 0000/1234/123456 default OTPs on the authorized test account.",
    "otp_rate_limit": "If weak OTPs are blocked, 5 rapid invalid attempts verify lockout/429 behaviour.",
    "jwt_alg_none_tamper": "Forge alg=none and bad-signature tokens against a token-protected route.",
    "refresh_token_reuse": "Replay the old token after logout to verify server-side revocation.",
    "cors_credential_leak": "If Origin: https://evil.com is reflected, cross-site credential theft is possible.",
    "sensitive_file_exposure": "Exposed `.env` / `.git/config` / firebase.json leaks secrets and source directly.",
    "unauth_replay": "No-auth and duplicate submits verify both authorization and idempotency guards.",
}


def _context_flags(context: dict | None) -> dict:
    ctx = context or {}
    practical = ctx.get("practical") if isinstance(ctx.get("practical"), dict) else {}
    vulnerable = sorted(
        key for key, value in practical.items()
        if isinstance(value, dict) and value.get("vulnerable") is True
    )
    tested = sorted(k for k, v in practical.items() if isinstance(v, dict))
    last = str(ctx.get("last_check") or "").strip()
    blob = " ".join(
        str(practical.get(key, {}).get(field) or "")
        for key in tested
        for field in ("endpoint", "explanation_en", "raw_response_json")
    ).lower()
    findings_blob = json.dumps(ctx.get("findings") or [], ensure_ascii=False).lower()
    return {
        "practical": practical,
        "vulnerable": vulnerable,
        "tested": tested,
        "last": last,
        "blob": f"{blob} {findings_blob} {' '.join(str(v) for v in ctx.values() if isinstance(v, str)).lower()}",
        "http_status": ctx.get("http_status"),
        "endpoint": ctx.get("endpoint") or "",
        "target_type": ctx.get("target_type") or "API",
    }


def recommend_check(context: dict | None = None) -> dict:
    """Deterministic next-check recommendation with 1-tap auto-trigger metadata."""
    flags = _context_flags(context)
    practical = flags["practical"]
    blob = flags["blob"]
    last = flags["last"]

    def pick(check_id: str, reason_hi: str = "", reason_en: str = "") -> dict:
        return {
            "check_id": check_id,
            "label": PRACTICAL_LABELS.get(check_id, check_id),
            "reason_hi": reason_hi or CHECK_REASONS_HI.get(check_id, ""),
            "reason_en": reason_en or CHECK_REASONS_EN.get(check_id, ""),
            "auto_trigger": {"method": "POST", "endpoint": "/api/scan/practical-poc-step", "check_type": check_id},
        }

    # Highest-signal keyword routes first.
    if "otp" in blob and flags["vulnerable"] and "otp" in " ".join(flags["vulnerable"]):
        if "otp_weak_backdoor" not in practical:
            return pick("otp_weak_backdoor")
    if any(word in blob for word in ("alg=none", "jwt", "bad signature")) and "jwt_alg_none_tamper" not in practical:
        return pick("jwt_alg_none_tamper")
    if any(word in blob for word in ("idor", "user_id", "bola")) and "idor_user_swap" not in practical:
        return pick("idor_user_swap")
    if any(word in blob for word in ("cors", "origin")) and "cors_credential_leak" not in practical:
        return pick("cors_credential_leak")
    if any(word in blob for word in (".env", ".git", "swagger", "firebase")) and "sensitive_file_exposure" not in practical:
        return pick("sensitive_file_exposure")
    if any(word in blob for word in ("webhook", "callback", "razorpay", "cashfree", "paytm")) and "webhook_signature_spoof" not in practical:
        return pick("webhook_signature_spoof")
    if any(word in blob for word in ("negative", "amount")) and "wallet_amount_tamper" not in practical:
        return pick("wallet_amount_tamper")

    # Follow the chain from the last executed check.
    if last in NEXT_AFTER:
        nxt = NEXT_AFTER[last]
        if nxt not in practical:
            return pick(nxt)

    # If the last check was vulnerable, escalate; if protected, broaden.
    if last in flags["vulnerable"]:
        for candidate in ("race_condition_burst", "webhook_signature_spoof", "idor_user_swap", "unauth_replay"):
            if candidate not in practical:
                return pick(candidate)
    else:
        for candidate in ("negative_amount_tamper", "http_param_pollution", "mass_assignment_admin", "otp_response_leak"):
            if candidate not in practical:
                return pick(candidate)

    # First untested check in the canonical order.
    for candidate in DEFAULT_ORDER:
        if candidate not in practical:
            return pick(candidate)

    return {
        "check_id": "unauth_replay",
        "label": PRACTICAL_LABELS["unauth_replay"],
        "reason_hi": "Saare 16 checks cover ho gaye — final replay/idempotency proof dobara run karke PDF sync karo.",
        "reason_en": "All 16 checks are covered — rerun the replay/idempotency proof and sync the PDF.",
        "auto_trigger": {"method": "POST", "endpoint": "/api/scan/practical-poc-step", "check_type": "unauth_replay"},
    }


def _verdict_line(context: dict | None) -> tuple[str, str]:
    flags = _context_flags(context)
    practical = flags["practical"]
    vuln = flags["vulnerable"]
    if vuln:
        hi = "Abhi tak " + ", ".join(vuln[:3]) + " VULNERABLE nikle hain — matlab server client ke bheje amount/role/OTP par bharosa kar raha hai."
        en = "So far " + ", ".join(vuln[:3]) + " are VULNERABLE, meaning the server trusts client-supplied amount/role/OTP values."
    elif practical:
        hi = "Abhi tak ke checks PROTECTED hain — server ne tampered requests reject kiye, lekin chain complete karne ke liye agla check zaroori hai."
        en = "Checks so far are PROTECTED — the server rejected tampered requests, but the chain is not complete yet."
    else:
        hi = "Abhi koi live check nahi chala. Pehle ek practical check chalao, phir main exact risk aur agla step bata dunga."
        en = "No live check has run yet. Run one practical check and I will explain the exact risk and next step."
    return hi, en


def _fallback_reply(question: str, context: dict | None, rec: dict) -> str:
    hi_line, _en_line = _verdict_line(context)
    status = _context_flags(context).get("http_status")
    status_line = f" Last server status: HTTP {status}." if status else ""
    q = (question or "").strip()
    opener = f"'{q}' — " if q else ""
    return (
        f"{opener}{hi_line}{status_line}\n"
        f"Attack chain: attacker pehle client-controlled field (amount/role/user_id) bhejta hai, server agar use ledger se verify nahi karta "
        f"toh balance, VIP role ya doosre user ka data badal jata hai; payment webhook case me bina HMAC verify kiye direct credit ho jata hai.\n"
        f"Agla step: **{rec['label']}** (`{rec['check_id']}`) chalao — {rec['reason_hi']}"
    )


def _build_prompt(question: str, context: dict | None, rec: dict) -> str:
    hi_line, _ = _verdict_line(context)
    flags = _context_flags(context)
    ctx_slim = {
        "target_url": (context or {}).get("target_url"),
        "target_type": flags.get("target_type"),
        "http_status": flags.get("http_status"),
        "endpoint": flags.get("endpoint"),
        "last_check": flags.get("last"),
        "vulnerable_checks": flags.get("vulnerable"),
        "tested_checks": flags.get("tested"),
        "security_score": (context or {}).get("security_score"),
    }
    return (
        "You are Kavach-Copilot, a friendly senior Indian pentester. Answer in natural Hinglish "
        "(Hindi words in Latin script, technical terms in English). Be conversational, peer-like, "
        "never robotic. Keep it under 160 words. Use exactly three short parts:\n"
        "1) Matlab (plain meaning of the current result),\n"
        "2) Attack chain (how an attacker chains it),\n"
        "3) Agla step (the recommended live check id and why).\n"
        "Safety: authorized test accounts only; never suggest touching third-party accounts.\n\n"
        f"Current plain reading: {hi_line}\n"
        f"Recommended check: {rec['check_id']} ({rec['label']}) — {rec['reason_en']}\n"
        f"Context JSON: {json.dumps(ctx_slim, ensure_ascii=False)}\n"
        f"User question: {question or 'Is endpoint ka risk samjhao aur agla check batao.'}"
    )


async def copilot_advise(
    question: str = "",
    context: dict | None = None,
    conn: sqlite3.Connection | None = None,
    max_providers: int = 3,
) -> dict:
    """Answer with the fastest available vault provider, else deterministic Hinglish."""
    started = time.perf_counter()
    rec = recommend_check(context)
    fallback = _fallback_reply(question, context, rec)
    keys = []
    if conn is not None:
        try:
            keys = get_active_keys(conn)
        except Exception:
            keys = []

    ranked = sorted(
        keys,
        key=lambda k: (
            PROVIDER_ORDER.index(str(k.get("provider") or "").lower())
            if str(k.get("provider") or "").lower() in PROVIDER_ORDER
            else len(PROVIDER_ORDER),
            int(k.get("id") or 0),
        ),
    )
    prompt = _build_prompt(question, context, rec)
    tried: list[dict] = []
    for key in ranked[: max(1, max_providers)]:
        provider = str(key.get("provider") or "").lower()
        if provider not in PROVIDER_ORDER:
            continue
        result = await call_provider(
            provider=provider,
            api_key=str(key.get("api_key") or ""),
            model_name=str(key.get("model_name") or ""),
            base_url=str(key.get("base_url") or ""),
            prompt=prompt,
            max_tokens=360,
        )
        tried.append(
            {
                "provider": provider,
                "status": result.get("status"),
                "ok": result.get("ok"),
                "error": result.get("error"),
            }
        )
        if result.get("ok") and str(result.get("reply") or "").strip():
            reply = str(result["reply"]).strip()
            return {
                "ok": True,
                "mode": "ai",
                "version": COPILOT_VERSION,
                "provider": provider,
                "provider_label": PROVIDER_SPEED_LABEL.get(provider, provider),
                "key_id": key.get("id"),
                "model": key.get("model_name") or "",
                "reply": reply,
                "reply_hi": reply,
                "reply_en": reply,
                "recommendation": rec,
                "providers_tried": tried,
                "latency_ms": int((time.perf_counter() - started) * 1000),
                "generated_at": datetime.utcnow().isoformat(),
                "safety": {"authorized_test_account_only": True, "raw_key_exposed": False},
            }

    return {
        "ok": True,
        "mode": "deterministic",
        "version": COPILOT_VERSION,
        "provider": "rule-based",
        "provider_label": "Kavach deterministic advisor (0 active keys)",
        "key_id": None,
        "model": "",
        "reply": fallback,
        "reply_hi": fallback,
        "reply_en": fallback,
        "recommendation": rec,
        "providers_tried": tried,
        "active_key_count": len(ranked),
        "latency_ms": int((time.perf_counter() - started) * 1000),
        "generated_at": datetime.utcnow().isoformat(),
        "safety": {"authorized_test_account_only": True, "raw_key_exposed": False},
    }


def quick_chips() -> list[dict]:
    return [
        {
            "label_hi": "Agla attack kya check karoon?",
            "label_en": "What should I test next?",
            "prompt": "Agla attack kya check karoon? Current result ke hisaab se exact check batao.",
        },
        {
            "label_hi": "Client ko Hindi mein samjhao",
            "label_en": "Explain to the client in Hindi",
            "prompt": "Client ko simple Hindi/Hinglish mein samjhao ki ye risk kya hai aur business impact kya hai.",
        },
        {
            "label_hi": "Is endpoint ka risk kya hai?",
            "label_en": "What is this endpoint's risk?",
            "prompt": "Is endpoint ka risk, attack chain aur fix short mein batao.",
        },
    ]
