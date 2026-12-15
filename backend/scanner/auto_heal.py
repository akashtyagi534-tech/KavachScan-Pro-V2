"""KavachScan Pro Max — AI Auto-Heal Patch Generator (v4.6.0, additive).

Given one finding, produce ready-to-apply hardening snippets for the common
deployment targets plus .env sanitization steps and a code-level patch.
Gemini is used when configured; a deterministic template engine is always
available as fallback. Keys come from env / caller — never hardcoded.
"""

from __future__ import annotations

import json
import os

import httpx

from scanner.one_click_agent import AI_ENDPOINT, AI_MODELS, _extract_json_object

FILE_KEYS = ("nginx.conf", "vercel.json", "railway.toml", "htaccess")


def _template_patch(finding: dict) -> dict:
    """Deterministic, safe-by-default hardening templates."""
    title = str(finding.get("title_en") or finding.get("title") or "Finding")
    category = str(finding.get("category") or "")
    location = str(finding.get("exact_location") or finding.get("location") or "")
    evidence = str(finding.get("extracted_evidence") or finding.get("evidence") or "")
    low = f"{title} {category} {location} {evidence}".lower()

    nginx = ["# KavachScan auto-heal hardening snippet (review before applying)",
             "add_header Strict-Transport-Security 'max-age=31536000; includeSubDomains; preload' always;",
             "add_header X-Content-Type-Options 'nosniff' always;",
             "add_header X-Frame-Options 'DENY' always;",
             "add_header Referrer-Policy 'strict-origin-when-cross-origin' always;"]
    if "cors" in low or "origin" in low:
        nginx.append("add_header Access-Control-Allow-Origin 'https://your-trusted-domain.com' always;")
    if ".env" in low or "git" in low or "secret" in low or "key" in low:
        nginx += ["location ~ /\\.(env|git|sql|zip|bak|map)$ { deny all; return 403; }",
                  "location ~* /(swagger|docs|actuator|phpinfo|server-status) { return 404; }"]
    if "jwt" in low or "auth" in low or "idor" in low:
        nginx.append("# Enforce server-side JWT verification + RBAC on every /api/* route")

    vercel = {
        "headers": [
            {"source": "/(.*)", "headers": [
                {"key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains; preload"},
                {"key": "X-Content-Type-Options", "value": "nosniff"},
                {"key": "X-Frame-Options", "value": "DENY"},
                {"key": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
            ]},
        ],
    }
    railway = [
        "[build]",
        "builder = \"DOCKERFILE\"",
        "dockerfilePath = \"Dockerfile\"",
        "",
        "[deploy]",
        "healthcheckPath = \"/api/health\"",
        "restartPolicyType = \"ON_FAILURE\"",
        "restartPolicyMaxRetries = 3",
        "",
        "# Set secrets in Railway Variables, never in source files.",
    ]
    htaccess = [
        "RewriteEngine On",
        "RewriteRule ^\\.(env|git|sql|zip|bak|map) - [F,L]",
        "Header always set X-Content-Type-Options \"nosniff\"",
        "Header always set X-Frame-Options \"DENY\"",
        "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
    ]
    env_steps = [
        "Move every literal API key / password out of source into server environment variables.",
        "Rotate the exposed credential at its provider console before deploying this patch.",
        "Add .env, *.env and secret files to .gitignore; scrub git history if they were committed.",
        "Enable provider-side restrictions (HTTP referrer, SHA-1, IP allowlist) on replacement keys.",
    ]
    if "firebase" in low:
        env_steps.append("Enforce Firebase Security Rules and App Check; do not rely on client-side config secrecy.")
    if "payment" in low or "razorpay" in low or "stripe" in low:
        env_steps.append("Keep rzp_live_/sk_live_ secrets server-side; verify webhooks with HMAC-SHA256.")

    code_patch = (
        "# Server-side guard (Python / FastAPI example)\n"
        "import os\n"
        "from fastapi import HTTPException\n\n"
        "SECRET = os.environ.get('SECURE_SECRET_KEY', '')\n"
        "if not SECRET:\n"
        "    raise RuntimeError('Missing SECURE_SECRET_KEY in server environment')\n\n"
        "@app.middleware('http')\n"
        "async def security_headers(request, call_next):\n"
        "    resp = await call_next(request)\n"
        "    resp.headers['X-Content-Type-Options'] = 'nosniff'\n"
        "    resp.headers['X-Frame-Options'] = 'DENY'\n"
        "    resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'\n"
        "    return resp\n"
    )
    return {
        "engine": "deterministic-template (offline)",
        "finding": title[:180],
        "nginx.conf": "\n".join(nginx),
        "vercel.json": json.dumps(vercel, indent=2),
        "railway.toml": "\n".join(railway),
        ".htaccess": "\n".join(htaccess),
        "env_sanitization": env_steps,
        "code_patch": code_patch,
        "note": "Review and adapt hostnames/routes before applying. Never commit live credentials.",
    }


async def generate_auto_heal_patch(
    finding: dict,
    api_keys: list[str] | None = None,
    model: str = "gemini-3.5-flash-lite",
) -> dict:
    """AI-generated patch bundle with a guaranteed offline fallback."""
    keys = [k.strip() for k in (api_keys or []) if k and k.strip()]
    if not keys:
        for name in ("GEMINI_API_KEY_1", "GEMINI_API_KEY_2", "GEMINI_API_KEY",
                     "GEMINI_BACKUP_KEY_2", "GEMINI_BACKUP_KEY_3"):
            value = os.environ.get(name, "").strip()
            if value:
                keys.append(value)
    fallback = _template_patch(finding)
    if not keys:
        return fallback

    finding_json = json.dumps(
        {
            "title": str(finding.get("title_en") or finding.get("title", ""))[:200],
            "category": str(finding.get("category", ""))[:120],
            "location": str(finding.get("exact_location") or finding.get("location", ""))[:200],
            "evidence": str(finding.get("extracted_evidence") or finding.get("evidence", ""))[:200],
        },
        ensure_ascii=False,
    )
    prompt = (
        "You are an authorized application security engineer. Return ONLY strict JSON, "
        "no markdown fences, with these exact keys: nginx.conf, vercel.json, railway.toml, "
        ".htaccess, env_sanitization (array of short strings), code_patch (string), note. "
        "Provide production-safe, copy-pasteable hardening for this single finding. "
        "Never include real secret values or offensive payloads.\n"
        f"FINDING: {finding_json}\n"
    )
    models = [model] if model else list(AI_MODELS)
    for mdl in models:
        for key in keys[:2]:
            try:
                async with httpx.AsyncClient(timeout=16.0) as client:
                    resp = await client.post(
                        AI_ENDPOINT.format(model=mdl),
                        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                        json={
                            "contents": [{"parts": [{"text": prompt}]}],
                            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2200},
                        },
                    )
                if resp.status_code != 200:
                    continue
                raw = resp.json()
                parts = (((raw.get("candidates") or [{}])[0].get("content") or {}).get("parts") or [])
                obj = _extract_json_object("".join(str(p.get("text", "")) for p in parts))
                if not any(k in obj for k in FILE_KEYS):
                    continue
                result = dict(fallback)
                for k in FILE_KEYS:
                    if obj.get(k):
                        result[k] = str(obj[k])[:6000]
                if isinstance(obj.get("env_sanitization"), list):
                    result["env_sanitization"] = [str(x)[:240] for x in obj["env_sanitization"][:10]]
                if obj.get("code_patch"):
                    result["code_patch"] = str(obj["code_patch"])[:6000]
                result["engine"] = f"gemini:{mdl}"
                result["note"] = str(obj.get("note") or fallback["note"])[:300]
                return result
            except Exception:
                continue
    return fallback
