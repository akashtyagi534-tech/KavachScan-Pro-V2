"""KavachScan Pro Max v6.4.0 - Deep APK secret, JWT, token & HMAC-salt miner.

Add-only helper used by the existing APK surface extractor. It scans
``classes*.dex``, ``lib/**/libapp.so``, ``assets/**``, ``AndroidManifest.xml``
and ``res/values/strings.xml`` for high-confidence authentication artifacts:

  * embedded JWTs (``eyJ...``)
  * hardcoded ``Bearer`` / ``access_token`` / ``api_key`` / ``secret_key`` values
  * HMAC signing salts (``hmac_salt`` / ``sign_key`` / ``hmac_key``)
  * staging / QA / sandbox backend hosts
  * internal ``/v1`` / ``/v2`` checkout, wallet and payment mutation paths

Only masked values are returned in reports. A single best candidate is returned
as ``auto_test_token`` so the authorized client UI can auto-fill ``test_token``.

Safety: this module is completely offline/static. It never executes APK code,
never opens a network socket and never logs a raw token.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import re
import zipfile
from urllib.parse import urlparse

MAX_MEMBER_BYTES = 24 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SECRETS = 80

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
    ".html",
    ".csv",
)

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}")
BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/\-]{16,400}=*)")
ASSIGN_RE = re.compile(
    r"(?i)[\"']?\b(api[_-]?key|access[_-]?token|auth[_-]?token|id[_-]?token|"
    r"refresh[_-]?token|bearer[_-]?token|token|client[_-]?secret|secret[_-]?key|"
    r"hmac[_-]?salt|hmac[_-]?key|sign[_-]?key|signing[_-]?key|app[_-]?secret|"
    r"private[_-]?key|razorpay[_-]?key[_-]?secret)\b[\"']?\s*[:=]\s*[\"']?"
    r"([A-Za-z0-9+/=._~:\-]{12,400})[\"']?"
)
STAGING_HOST_RE = re.compile(
    r"(?i)\b(?:staging|stage|stg|dev|uat|qa|sandbox|preprod|test)[.-][A-Za-z0-9.-]{3,80}"
)
URL_RE = re.compile(r"https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._~%/?=&+\-{}]*)?")
MUTATION_PATH_RE = re.compile(
    r"(?<![\w.])/(?:api(?:/v\d+)?/|v\d+/)?(?:[A-Za-z0-9_-]+/)*"
    r"(?:wallet|withdraw|withdrawal|balance|deposit|claim|bonus|payment|payout|"
    r"checkout|order|credit|topup|recharge|redeem)(?:/[A-Za-z0-9_?=&.%\-]+)*",
    re.IGNORECASE,
)

PLACEHOLDER_HINTS = (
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
    "null",
    "true",
    "false",
)

NOISE_SUFFIXES = (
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

TOKEN_KINDS = {
    "jwt": "JWT",
    "bearer": "Bearer token",
    "access_token": "Access token",
    "auth_token": "Auth token",
    "id_token": "ID token",
    "refresh_token": "Refresh token",
    "bearer_token": "Bearer token",
    "token": "API token",
}
KEY_KINDS = {
    "api_key": "API key",
    "client_secret": "Client secret",
    "secret_key": "Secret key",
    "hmac_salt": "HMAC signing salt",
    "hmac_key": "HMAC signing key",
    "sign_key": "Request signing key",
    "signing_key": "Request signing key",
    "app_secret": "App signing secret",
    "private_key": "Private key",
    "razorpay_key_secret": "Razorpay key secret",
}
PRIORITY = (
    "jwt",
    "bearer",
    "access_token",
    "auth_token",
    "id_token",
    "refresh_token",
    "bearer_token",
    "token",
    "api_key",
    "hmac_salt",
    "hmac_key",
    "sign_key",
    "signing_key",
    "client_secret",
    "secret_key",
    "app_secret",
    "razorpay_key_secret",
    "private_key",
)


def mask_secret(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if len(raw) <= 12:
        return raw[:2] + "*" * max(2, len(raw) - 2)
    return f"{raw[:6]}...{raw[-4:]}"


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _is_jwt(value: str) -> bool:
    parts = (value or "").split(".")
    if len(parts) != 3:
        return False
    try:
        for part in parts[:2]:
            padded = part + "=" * (-len(part) % 4)
            obj = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", "ignore"))
            if not isinstance(obj, dict):
                return False
        return True
    except Exception:
        return False


def _is_sdk_noise(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return False
    return any(h == suffix or h.endswith("." + suffix) for suffix in NOISE_SUFFIXES)


def _plausible_secret(value: str, kind: str = "") -> bool:
    raw = (value or "").strip().strip("\"'`")
    if not (10 <= len(raw) <= 400):
        return False
    low = raw.lower()
    if any(hint in low for hint in PLACEHOLDER_HINTS):
        return False
    if low.startswith(("http://", "https://", "bearer ", "basic ")):
        return False
    if re.fullmatch(r"[\d.\s]+", raw):
        return False
    if low.startswith(("rzp_live_", "rzp_test_", "sk_live_", "sk_test_", "aiza", "ghp_", "xoxb-")):
        return bool(re.search(r"[A-Za-z0-9]", raw)) and len(raw) >= 16
    if _is_jwt(raw):
        return True
    if kind in KEY_KINDS:
        return _shannon_entropy(raw) >= 2.6 and len(raw) >= 12
    has_digit = bool(re.search(r"\d", raw))
    has_case = bool(re.search(r"[a-z]", raw)) and bool(re.search(r"[A-Z]", raw))
    return has_digit and _shannon_entropy(raw) >= 3.0 and (has_case or "._-" in raw)


def _utf16_ascii_runs(data: bytes, min_len: int = 6, max_runs: int = 8000) -> str:
    """Pull ASCII characters stored as UTF-16LE without decoding binary noise."""
    out: list[str] = []
    run: list[str] = []
    for idx in range(0, len(data) - 1, 2):
        lo = data[idx]
        hi = data[idx + 1]
        if hi == 0 and 32 <= lo < 127:
            run.append(chr(lo))
        else:
            if len(run) >= min_len:
                out.append("".join(run))
                if len(out) >= max_runs:
                    break
            run = []
    if len(run) >= min_len and len(out) < max_runs:
        out.append("".join(run))
    return "\n".join(out)


def _member_text(name: str, data: bytes) -> str:
    lower = name.lower()
    is_text = lower.endswith(
        (".xml", ".json", ".txt", ".js", ".properties", ".env", ".yaml", ".yml",
         ".html", ".csv", ".kt", ".java", ".smali", ".dart")
    )
    if is_text:
        text = data.decode("utf-8", errors="ignore")
    else:
        runs = re.findall(rb"[ -~]{6,400}", data)
        text = "\n".join(run.decode("ascii", errors="ignore") for run in runs)
    # AndroidManifest.xml / Flutter libapp.so may store strings as UTF-16LE.
    utf16 = _utf16_ascii_runs(data)
    if utf16:
        text += "\n" + utf16
    return text


def _looks_relevant(name: str) -> bool:
    lower = name.lower()
    if lower.startswith("classes") and lower.endswith(".dex"):
        return True
    if lower.endswith(".dex"):
        return True
    if lower.startswith("lib/") and lower.endswith(".so"):
        return True
    if lower == "androidmanifest.xml":
        return True
    if lower.endswith("/values/strings.xml") or lower == "res/values/strings.xml":
        return True
    if lower.startswith("assets/") and lower.endswith(TEXT_MEMBER_EXTS):
        return True
    return False


def _record(
    kind: str,
    value: str,
    source: str,
    confidence: str = "high",
) -> dict:
    label = TOKEN_KINDS.get(kind) or KEY_KINDS.get(kind) or "Secret"
    return {
        "kind": kind,
        "label": label,
        "masked": mask_secret(value),
        "sha256_8": hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()[:8],
        "source": source[:160],
        "length": len(value),
        "confidence": confidence,
        "auto_fillable": kind in TOKEN_KINDS,
    }


def _empty_report(filename: str = "", error: str = "") -> dict:
    return {
        "ok": not bool(error),
        "miner": "deep-apk-secret-miner-v6.4.0",
        "filename": filename or "uploaded_target.apk",
        "members_scanned": 0,
        "counts": {"total": 0},
        "secrets": [],
        "auto_test_token": "",
        "staging_urls": [],
        "mutation_endpoints": [],
        "error": error,
    }


def mine_apk_secrets(apk_bytes: bytes, filename: str = "") -> dict:
    """Statically mine an APK for auth artifacts. Never executes APK code."""
    if not apk_bytes:
        return _empty_report(filename, "empty APK")
    try:
        archive = zipfile.ZipFile(io.BytesIO(apk_bytes))
    except Exception as exc:
        return _empty_report(filename, f"not a valid APK/ZIP: {type(exc).__name__}")

    secrets: dict[tuple[str, str], dict] = {}
    staging_urls: list[str] = []
    mutation_endpoints: list[str] = []
    counts: dict[str, int] = {}
    members = 0
    processed = 0

    with archive:
        for info in archive.infolist():
            name = info.filename
            if not name or info.file_size <= 0:
                continue
            if not _looks_relevant(name):
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                continue
            if processed > MAX_TOTAL_BYTES:
                break
            try:
                data = archive.read(info)[:MAX_MEMBER_BYTES]
            except Exception:
                continue
            processed += len(data)
            members += 1
            text = _member_text(name, data)
            if not text:
                continue

            seen_here: set[tuple[str, str]] = set()

            for match in JWT_RE.findall(text):
                if _plausible_secret(match, "jwt"):
                    seen_here.add(("jwt", match))
            for match in BEARER_RE.findall(text):
                if _plausible_secret(match, "bearer"):
                    seen_here.add(("bearer", match))
            for kind_raw, value in ASSIGN_RE.findall(text):
                kind = re.sub(r"[^a-z0-9]+", "_", kind_raw.lower()).strip("_")
                if _plausible_secret(value, kind):
                    seen_here.add((kind, value))

            for kind, value in seen_here:
                if (kind, value) in secrets:
                    continue
                if len(secrets) >= MAX_SECRETS:
                    break
                secrets[(kind, value)] = _record(kind, value, name)
                counts[kind] = counts.get(kind, 0) + 1

            for url in URL_RE.findall(text)[:40]:
                clean = url.rstrip(".,;:)]}'\"")
                host = (urlparse(clean).hostname or "").lower()
                if host and STAGING_HOST_RE.search(host):
                    if clean not in staging_urls and len(staging_urls) < 12:
                        staging_urls.append(clean)
                path = urlparse(clean).path or ""
                if path and MUTATION_PATH_RE.search(path):
                    if clean not in mutation_endpoints and len(mutation_endpoints) < 20:
                        mutation_endpoints.append(clean)
            for match in MUTATION_PATH_RE.findall(text)[:20]:
                rel = match.strip()
                if rel and rel not in mutation_endpoints and len(mutation_endpoints) < 20:
                    mutation_endpoints.append(rel)
            for host in STAGING_HOST_RE.findall(text)[:8]:
                clean_host = host.strip(".,;:)]}'\"")
                if len(clean_host) >= 6 and len(staging_urls) < 12:
                    candidate = f"https://{clean_host}"
                    if all(urlparse(candidate).hostname != urlparse(u).hostname for u in staging_urls):
                        staging_urls.append(candidate)

            if len(secrets) >= MAX_SECRETS and len(staging_urls) >= 12:
                break

    order = {kind: idx for idx, kind in enumerate(PRIORITY)}
    ordered = sorted(
        secrets.values(),
        key=lambda item: (order.get(item["kind"], 99), -item["length"]),
    )
    auto_token = ""
    for kind, value in sorted(
        ((k, v) for (k, v) in secrets.keys()),
        key=lambda kv: order.get(kv[0], 99),
    ):
        record = secrets.get((kind, value)) or {}
        if record.get("auto_fillable") and not auto_token:
            auto_token = value
            break

    counts["total"] = len(ordered)
    return {
        "ok": True,
        "miner": "deep-apk-secret-miner-v6.4.0",
        "filename": filename or "uploaded_target.apk",
        "members_scanned": members,
        "counts": counts,
        "secrets": ordered,
        "auto_test_token": auto_token,
        "staging_urls": staging_urls[:12],
        "mutation_endpoints": mutation_endpoints[:20],
        "error": "",
    }


__all__ = ["mine_apk_secrets", "mask_secret", "STAGING_HOST_RE", "JWT_RE"]
