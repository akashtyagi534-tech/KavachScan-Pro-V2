"""KavachScan Pro Max - 5-provider AI Key Vault (v4.9.9).

Keys are encrypted at rest with the same stdlib HMAC-CTR construction used by
the rest of the backend, and are never returned raw. API responses only carry a
masked preview such as ``AIzaSy••••••9xQ``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime

import httpx

PROVIDERS: dict[str, dict] = {
    "gemini": {
        "label": "Google Gemini",
        "models": ["gemini-2.5-flash", "gemini-2.5-pro"],
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "default_tier": "free_daily",
        "style": "gemini",
    },
    "groq": {
        "label": "Groq",
        "models": ["llama-3.3-70b-versatile", "deepseek-r1-distill-llama-70b"],
        "base_url": "https://api.groq.com/openai/v1",
        "default_tier": "free_daily",
        "style": "openai",
    },
    "openrouter": {
        "label": "OpenRouter",
        "models": ["deepseek/deepseek-r1:free", "qwen/qwen-2.5-72b-instruct:free"],
        "base_url": "https://openrouter.ai/api/v1",
        "default_tier": "free_daily",
        "style": "openai",
    },
    "mistral": {
        "label": "Mistral AI",
        "models": ["mistral-small-latest"],
        "base_url": "https://api.mistral.ai/v1",
        "default_tier": "free_daily",
        "style": "openai",
    },
    "cerebras": {
        "label": "Cerebras",
        "models": ["llama-3.3-70b"],
        "base_url": "https://api.cerebras.ai/v1",
        "default_tier": "free_daily",
        "style": "openai",
    },
}
TIERS = ("free_always", "free_daily", "paid_pro")
TIER_LABELS = {
    "free_always": "🆓 Always-Free",
    "free_daily": "⏳ Daily-Free",
    "paid_pro": "💳 Paid/Pro",
}

_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS ai_api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    label TEXT DEFAULT '',
    tier TEXT DEFAULT 'free_daily',
    model_name TEXT DEFAULT '',
    base_url TEXT DEFAULT '',
    api_key_encrypted TEXT NOT NULL,
    is_active INTEGER DEFAULT 1,
    last_status TEXT DEFAULT 'untested',
    created_at TEXT NOT NULL
)
"""


def _vault_key() -> bytes:
    seed = (
        os.environ.get("DB_ENCRYPTION_KEY")
        or os.environ.get("ADMIN_PIN")
        or "kavach-internal-fallback-seed"
    ).encode("utf-8")
    return hashlib.sha256(b"kavach_ai_vault_v1:" + seed).digest()


def encrypt_api_key(plaintext: str) -> str:
    raw = (plaintext or "").strip()
    if not raw:
        return ""
    if raw.startswith("enc:v1:"):
        return raw
    nonce = secrets.token_bytes(12)
    key = _vault_key()
    payload = raw.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(payload):
        stream.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(payload, stream[: len(payload)]))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + tag + cipher).decode("ascii")


def decrypt_api_key(stored: str) -> str:
    value = (stored or "").strip()
    if not value or not value.startswith("enc:v1:"):
        return value
    try:
        blob = base64.urlsafe_b64decode(value[7:].encode("ascii"))
        nonce, tag, cipher = blob[:12], blob[12:28], blob[28:]
        key = _vault_key()
        expected = hmac.new(key, nonce + cipher, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            return ""
        stream = bytearray()
        counter = 0
        while len(stream) < len(cipher):
            stream.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
            counter += 1
        return bytes(a ^ b for a, b in zip(cipher, stream[: len(cipher)])).decode("utf-8")
    except Exception:
        return ""


def mask_api_key(raw: str) -> str:
    value = (raw or "").strip()
    if not value:
        return ""
    if len(value) <= 8:
        return "••••" + value[-2:]
    return f"{value[:5]}••••••{value[-3:]}"


def ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(_CREATE_SQL)
    conn.commit()


def _row_public(row: sqlite3.Row | dict) -> dict:
    data = dict(row)
    raw = decrypt_api_key(str(data.pop("api_key_encrypted", "") or ""))
    data["api_key_masked"] = mask_api_key(raw)
    data["is_active"] = bool(data.get("is_active"))
    return data


def list_keys(conn: sqlite3.Connection) -> dict:
    ensure_table(conn)
    rows = conn.execute("SELECT * FROM ai_api_keys ORDER BY id DESC").fetchall()
    keys = [_row_public(r) for r in rows]
    catalog = [
        {
            "provider": provider,
            "label": meta["label"],
            "models": meta["models"],
            "base_url": meta["base_url"],
            "default_tier": meta["default_tier"],
            "tiers": [{"id": t, "label": TIER_LABELS[t]} for t in TIERS],
            "configured_count": sum(1 for k in keys if k.get("provider") == provider),
            "active_count": sum(
                1 for k in keys if k.get("provider") == provider and k.get("is_active")
            ),
        }
        for provider, meta in PROVIDERS.items()
    ]
    return {
        "ok": True,
        "providers": catalog,
        "keys": keys,
        "active_count": sum(1 for k in keys if k.get("is_active")),
        "total_count": len(keys),
    }


def add_key(
    conn: sqlite3.Connection,
    provider: str,
    api_key: str,
    label: str = "",
    tier: str = "",
    model_name: str = "",
    base_url: str = "",
) -> dict:
    ensure_table(conn)
    provider = (provider or "").strip().lower()
    if provider not in PROVIDERS:
        raise ValueError(f"Unsupported provider. Use one of: {', '.join(PROVIDERS)}")
    raw_key = (api_key or "").strip()
    if len(raw_key) < 8:
        raise ValueError("api_key is required (min 8 chars)")
    meta = PROVIDERS[provider]
    tier = (tier or meta["default_tier"]).strip()
    if tier not in TIERS:
        raise ValueError(f"tier must be one of: {', '.join(TIERS)}")
    model_name = (model_name or meta["models"][0]).strip()
    base_url = (base_url or meta["base_url"]).strip().rstrip("/")
    cur = conn.execute(
        """INSERT INTO ai_api_keys
           (provider, label, tier, model_name, base_url, api_key_encrypted, is_active, last_status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, 1, 'untested', ?)""",
        (
            provider,
            (label or meta["label"])[:120],
            tier,
            model_name[:160],
            base_url[:300],
            encrypt_api_key(raw_key),
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM ai_api_keys WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _row_public(row)


def toggle_key(conn: sqlite3.Connection, key_id: int, is_active: bool | None = None) -> dict:
    ensure_table(conn)
    row = conn.execute("SELECT * FROM ai_api_keys WHERE id = ?", (key_id,)).fetchone()
    if not row:
        raise ValueError("AI key not found")
    next_state = (not bool(row["is_active"])) if is_active is None else bool(is_active)
    conn.execute("UPDATE ai_api_keys SET is_active = ? WHERE id = ?", (1 if next_state else 0, key_id))
    conn.commit()
    return _row_public(conn.execute("SELECT * FROM ai_api_keys WHERE id = ?", (key_id,)).fetchone())


def delete_key(conn: sqlite3.Connection, key_id: int) -> bool:
    ensure_table(conn)
    cur = conn.execute("DELETE FROM ai_api_keys WHERE id = ?", (key_id,))
    conn.commit()
    return cur.rowcount > 0


def get_active_keys(conn: sqlite3.Connection) -> list[dict]:
    ensure_table(conn)
    rows = conn.execute(
        "SELECT * FROM ai_api_keys WHERE is_active = 1 ORDER BY id ASC"
    ).fetchall()
    keys: list[dict] = []
    for row in rows:
        data = dict(row)
        raw = decrypt_api_key(str(data.get("api_key_encrypted") or ""))
        if not raw:
            continue
        data["api_key"] = raw
        data.pop("api_key_encrypted", None)
        keys.append(data)
    return keys


async def call_provider(
    provider: str,
    api_key: str,
    model_name: str,
    base_url: str,
    prompt: str,
    max_tokens: int = 96,
) -> dict:
    """Call one provider. Returns status so callers can fail over on 429."""
    provider = (provider or "").lower()
    meta = PROVIDERS.get(provider)
    if not meta:
        return {"ok": False, "status": 0, "reply": "", "error": "unsupported provider"}
    base = (base_url or meta["base_url"]).rstrip("/")
    model = model_name or meta["models"][0]
    timeout = httpx.Timeout(20.0, connect=8.0)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            if meta["style"] == "gemini":
                resp = await client.post(
                    f"{base}/models/{model}:generateContent",
                    headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"temperature": 0.2, "maxOutputTokens": max_tokens},
                    },
                )
            else:
                resp = await client.post(
                    f"{base}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://kavachscan.pro",
                        "X-Title": "KavachScan Pro Max",
                    },
                    json={
                        "model": model,
                        "messages": [{"role": "user", "content": prompt}],
                        "max_tokens": max_tokens,
                        "temperature": 0.2,
                    },
                )
        if resp.status_code != 200:
            return {
                "ok": False,
                "status": resp.status_code,
                "reply": "",
                "error": f"HTTP {resp.status_code}",
                "rate_limited": resp.status_code == 429,
            }
        data = resp.json()
        if meta["style"] == "gemini":
            parts = (((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
            reply = "".join(str(p.get("text", "")) for p in parts)
        else:
            reply = str(((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "")
        return {"ok": True, "status": 200, "reply": reply.strip()[:1200], "error": ""}
    except Exception as exc:
        return {"ok": False, "status": 0, "reply": "", "error": type(exc).__name__}


async def test_key_live(conn: sqlite3.Connection, key_id: int) -> dict:
    ensure_table(conn)
    row = conn.execute("SELECT * FROM ai_api_keys WHERE id = ?", (key_id,)).fetchone()
    if not row:
        raise ValueError("AI key not found")
    data = dict(row)
    raw = decrypt_api_key(str(data.get("api_key_encrypted") or ""))
    if not raw:
        raise ValueError("Stored key could not be decrypted")
    result = await call_provider(
        str(data["provider"]),
        raw,
        str(data.get("model_name") or ""),
        str(data.get("base_url") or ""),
        "Reply OK",
        max_tokens=12,
    )
    status = f"{'ok' if result.get('ok') else 'error'}:{result.get('status')}"
    conn.execute("UPDATE ai_api_keys SET last_status = ? WHERE id = ?", (status[:60], key_id))
    conn.commit()
    return {
        "ok": bool(result.get("ok")),
        "status": result.get("status"),
        "provider": data["provider"],
        "model": data.get("model_name"),
        "reply": (result.get("reply") or "")[:120],
        "error": result.get("error") or "",
        "key_masked": mask_api_key(raw),
        "last_status": status,
    }
