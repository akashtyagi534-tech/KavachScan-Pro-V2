"""KavachScan Pro Max v6.4.0 - 1-click raw request / cURL / HAR parser.

Static parser for authorized testers: accepts a pasted cURL command, a raw HTTP
request dump (PCAPdroid / HTTP Toolkit / Burp), a HAR entry or a small JSON
request snippet and returns a ready-to-run audit configuration.

Safety: purely local text parsing. Nothing is replayed or executed here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
from urllib.parse import parse_qsl, urlparse

MAX_INPUT = 250_000

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
TOKEN_BODY_KEYS = (
    "access_token",
    "auth_token",
    "id_token",
    "refresh_token",
    "token",
    "bearer_token",
    "jwt",
)
HEADER_TOKEN_KEYS = (
    "authorization",
    "x-auth-token",
    "x-access-token",
    "x-api-key",
    "api-key",
    "token",
)
SECRET_HEADER_KEYS = (
    "cookie",
    "x-device-id",
    "device-id",
    "x-sign",
    "sign",
    "x-signature",
    "x-request-sign",
)
BEARER_RE = re.compile(r"(?i)^\s*bearer\s+(.+)$")
URL_RE = re.compile(r"https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._~%/?=&+\-{}]*)?")
CURL_VALUE_FLAGS = {
    "-X", "--request",
    "-H", "--header",
    "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode",
    "-b", "--cookie",
    "--url",
    "-u", "--user",
    "-A", "--user-agent",
    "-e", "--referer",
    "-F", "--form",
    "--connect-to",
}
CURL_FLAGS_WITHOUT_VALUE = {
    "-s", "--silent", "-S", "--show-error", "-L", "--location", "-k", "--insecure",
    "-v", "--verbose", "--compressed", "-i", "--include", "-g", "--globoff",
    "--http1.1", "--http2", "--http2-prior-knowledge", "-f", "--fail",
}


def _mask(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if len(raw) <= 10:
        return raw[:2] + "*" * max(2, len(raw) - 2)
    return f"{raw[:6]}...{raw[-4:]}"


def _digest8(value: str) -> str:
    return hashlib.sha256((value or "").encode("utf-8", "ignore")).hexdigest()[:8]


def _headers_dict(raw) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            if key is not None:
                out[str(key).strip()] = str(value).strip()
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                key = item.get("name") or item.get("key") or ""
                value = item.get("value") or ""
                if key:
                    out[str(key).strip()] = str(value).strip()
    return out


def _parse_body(body: str, content_type: str = "") -> object:
    text = (body or "").strip()
    if not text:
        return {}
    lowered = (content_type or "").lower()
    if text.startswith("{") or text.startswith("["):
        try:
            return json.loads(text)
        except Exception:
            pass
    if "application/x-www-form-urlencoded" in lowered or re.fullmatch(
        r"[A-Za-z0-9_.~%+\-]+=[^\s&]*?(?:&[A-Za-z0-9_.~%+\-]+=[^\s&]*)*", text
    ):
        try:
            return dict(parse_qsl(text, keep_blank_values=True))
        except Exception:
            pass
    try:
        return json.loads(text)
    except Exception:
        return {"_raw": text[:4000]}


def _header_value(headers: dict[str, str], key: str) -> str:
    for name, value in headers.items():
        if name.lower() == key.lower():
            return (value or "").strip()
    return ""


def _token_from_headers(headers: dict[str, str]) -> tuple[str, str]:
    for name in HEADER_TOKEN_KEYS:
        value = _header_value(headers, name)
        if not value:
            continue
        if name.lower() == "authorization":
            match = BEARER_RE.match(value)
            if match:
                return match.group(1).strip(), "authorization-bearer"
        return value, f"header:{name}"
    cookie = _header_value(headers, "cookie")
    if cookie:
        match = re.search(r"(?i)(?:token|session|sessionid|auth|access_token)=([^;,\s]{8,400})", cookie)
        if match:
            return match.group(1), "cookie"
    return "", ""


def _token_from_body(body: object) -> tuple[str, str]:
    if isinstance(body, dict):
        for key in TOKEN_BODY_KEYS:
            value = body.get(key)
            if isinstance(value, str) and 8 <= len(value) <= 4000:
                return value, f"body:{key}"
    return "", ""


def _token_from_query(url: str) -> tuple[str, str]:
    try:
        query = urlparse(url).query
    except Exception:
        return "", ""
    if not query:
        return "", ""
    try:
        pairs = dict(parse_qsl(query, keep_blank_values=True))
    except Exception:
        return "", ""
    for key in TOKEN_BODY_KEYS:
        value = pairs.get(key, "")
        if value and 8 <= len(value) <= 4000:
            return value, f"query:{key}"
    return "", ""


def _detect_format(text: str) -> str:
    stripped = text.lstrip()
    low = stripped.lower()
    if low.startswith("curl ") or "\ncurl " in low or low.startswith("curl\\"):
        return "curl"
    first_line = stripped.splitlines()[0] if stripped.splitlines() else ""
    if re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/", first_line, re.I):
        return "raw_http"
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict) and isinstance(data.get("log"), dict):
                return "har"
            return "json"
        except Exception:
            pass
    if "HTTP/" in stripped[:500]:
        return "raw_http"
    if "curl" in low[:200]:
        return "curl"
    return "raw_http"


def _parse_curl(text: str) -> dict:
    normalized = re.sub(r"\\\s*\r?\n", " ", text)
    normalized = normalized.replace("\r\n", "\n")
    try:
        tokens = shlex.split(normalized, posix=True)
    except Exception:
        tokens = normalized.split()
    if tokens and tokens[0].lower() == "curl":
        tokens = tokens[1:]
    url = ""
    method = ""
    headers: dict[str, str] = {}
    body_parts: list[str] = []
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if token in CURL_FLAGS_WITHOUT_VALUE:
            idx += 1
            continue
        if token in CURL_VALUE_FLAGS:
            value = tokens[idx + 1] if idx + 1 < len(tokens) else ""
            idx += 2
            if token in ("-X", "--request"):
                method = value.upper()
            elif token in ("-H", "--header"):
                if ":" in value:
                    key, val = value.split(":", 1)
                    headers[key.strip()] = val.strip()
            elif token in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode"):
                body_parts.append(value)
            elif token in ("-b", "--cookie"):
                headers["Cookie"] = value
            elif token == "--url":
                url = value
            elif token in ("-u", "--user"):
                headers["Authorization"] = "Basic " + base64.b64encode(value.encode()).decode()
            continue
        if token.startswith("-"):
            idx += 1
            continue
        if not url and re.match(r"^https?://", token, re.I):
            url = token
        elif not url and not token.startswith("{"):
            url = token
        idx += 1
    return {
        "url": url,
        "method": method or ("POST" if body_parts else "GET"),
        "headers": headers,
        "body": "\n".join(body_parts),
        "content_type": _header_value(headers, "content-type"),
    }


def _parse_raw_http(text: str) -> dict:
    normalized = text.replace("\r\n", "\n")
    if "\n\n" in normalized:
        head, body = normalized.split("\n\n", 1)
    else:
        head, body = normalized, ""
    lines = head.splitlines()
    first = lines[0].strip() if lines else ""
    parts = first.split()
    method = parts[0].upper() if parts and parts[0].upper() in HTTP_METHODS else "POST"
    path = parts[1] if len(parts) > 1 else "/"
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line and not line.startswith((" ", "\t")):
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()
    host = _header_value(headers, "host")
    if path.lower().startswith(("http://", "https://")):
        url = path
    elif host:
        proto = _header_value(headers, "x-forwarded-proto") or "https"
        url = f"{proto}://{host}{path if path.startswith('/') else '/' + path}"
    else:
        url = path
    return {
        "url": url,
        "method": method,
        "headers": headers,
        "body": body.strip(),
        "content_type": _header_value(headers, "content-type"),
    }


def _parse_har(text: str) -> dict:
    data = json.loads(text)
    entries = ((data.get("log") or {}).get("entries") or []) if isinstance(data, dict) else []
    if not entries:
        return {"url": "", "method": "POST", "headers": {}, "body": "", "content_type": ""}
    request = entries[0].get("request") or {}
    headers = _headers_dict(request.get("headers"))
    post_data = request.get("postData") or {}
    body = post_data.get("text") if isinstance(post_data, dict) else ""
    return {
        "url": str(request.get("url") or ""),
        "method": str(request.get("method") or "POST").upper(),
        "headers": headers,
        "body": body or "",
        "content_type": _header_value(headers, "content-type")
        or str((post_data or {}).get("mimeType") or ""),
    }


def _parse_json_request(text: str) -> dict:
    data = json.loads(text)
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict):
        return {"url": "", "method": "POST", "headers": {}, "body": "", "content_type": ""}
    if isinstance(data.get("log"), dict):
        return _parse_har(text)
    request = data.get("request") if isinstance(data.get("request"), dict) else data
    headers = _headers_dict(request.get("headers") or request.get("header"))
    body = request.get("body", request.get("postData", request.get("data", "")))
    if isinstance(body, dict):
        body = json.dumps(body)
    elif isinstance(body, list):
        body = json.dumps(body)
    url = str(request.get("url") or request.get("endpoint_url") or request.get("endpoint") or "")
    method = str(request.get("method") or "POST").upper()
    return {
        "url": url,
        "method": method,
        "headers": headers,
        "body": body or "",
        "content_type": _header_value(headers, "content-type"),
    }


def _best_effort(text: str) -> dict:
    try:
        return _parse_raw_http(text)
    except Exception:
        pass
    match = URL_RE.search(text)
    url = match.group(0) if match else ""
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            if key.strip() and len(key.strip()) < 60:
                headers[key.strip()] = value.strip()
    return {
        "url": url,
        "method": "POST",
        "headers": headers,
        "body": "",
        "content_type": _header_value(headers, "content-type"),
    }


def _build_result(parsed: dict, fmt: str) -> dict:
    url = str(parsed.get("url") or "").strip()
    method = str(parsed.get("method") or "POST").upper()
    if method not in HTTP_METHODS:
        method = "POST"
    headers = {str(k): str(v) for k, v in (parsed.get("headers") or {}).items()}
    body_raw = parsed.get("body") or ""
    content_type = str(parsed.get("content_type") or "")
    body = _parse_body(body_raw if isinstance(body_raw, str) else json.dumps(body_raw), content_type)

    if url and not url.lower().startswith(("http://", "https://")):
        host = _header_value(headers, "host")
        url = f"https://{host}{url if url.startswith('/') else '/' + url}" if host else url

    token, token_source = _token_from_headers(headers)
    if not token:
        token, token_source = _token_from_body(body)
    if not token:
        token, token_source = _token_from_query(url)

    base_url = ""
    endpoint_path = ""
    endpoint_url = url
    if url.lower().startswith(("http://", "https://")):
        try:
            parsed_url = urlparse(url)
            base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
            endpoint_path = parsed_url.path or "/"
            if parsed_url.query:
                endpoint_path += "?" + parsed_url.query
            endpoint_url = f"{base_url}{parsed_url.path or ''}"
            if parsed_url.query:
                endpoint_url += "?" + parsed_url.query
        except Exception:
            pass

    sample_payload = body if isinstance(body, (dict, list)) else None
    warnings: list[str] = []
    if not url:
        warnings.append("No absolute URL found; paste a cURL/HTTP request with a URL or Host header.")
    if not token:
        warnings.append("No bearer token / cookie found; add Authorization or Cookie to auto-fill.")
    if not endpoint_path:
        warnings.append("Endpoint path not detected.")

    auto_fill = {
        "target_url": endpoint_url,
        "balance_check_url": "",
        "method": method,
        "auth_token": token,
        "sample_payload": sample_payload,
    }
    return {
        "ok": bool(url),
        "format_detected": fmt,
        "static_parse_only": True,
        "executed": False,
        "authorized_test_account_required": True,
        "target_base_url": base_url,
        "endpoint_path": endpoint_path,
        "endpoint_url": endpoint_url,
        "method": method,
        "headers": headers,
        "content_type": content_type,
        "body": body,
        "auth_token": token,
        "auth_token_masked": _mask(token),
        "auth_token_sha256_8": _digest8(token),
        "auth_token_source": token_source,
        "cookies": _header_value(headers, "cookie"),
        "device_id": _header_value(headers, "x-device-id") or _header_value(headers, "device-id"),
        "signature": _header_value(headers, "x-sign") or _header_value(headers, "sign")
        or _header_value(headers, "x-signature"),
        "custom_headers": {
            key: value for key, value in headers.items()
            if key.lower() in SECRET_HEADER_KEYS or key.lower().startswith("x-")
        },
        "auto_fill_tamper_config": auto_fill,
        "warnings": warnings,
    }


def parse_captured_request(raw: str) -> dict:
    """Parse a pasted cURL / raw HTTP / HAR / JSON snippet into a test config."""
    text = (raw or "").strip()
    if not text:
        return {
            "ok": False,
            "error": "Empty request. Paste a cURL command, raw HTTP dump, HAR or JSON snippet.",
            "format_detected": "unknown",
            "static_parse_only": True,
        }
    if len(text) > MAX_INPUT:
        text = text[:MAX_INPUT]
    fmt = _detect_format(text)
    try:
        if fmt == "curl":
            parsed = _parse_curl(text)
        elif fmt == "har":
            parsed = _parse_har(text)
        elif fmt == "json":
            parsed = _parse_json_request(text)
        elif fmt == "raw_http":
            parsed = _parse_raw_http(text)
        else:
            parsed = _best_effort(text)
    except Exception as exc:
        try:
            parsed = _best_effort(text)
            fmt = "best_effort"
        except Exception:
            return {
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "format_detected": fmt,
                "static_parse_only": True,
            }
    result = _build_result(parsed, fmt)
    if not result.get("ok") and not result.get("endpoint_url"):
        result["error"] = "Could not detect a target URL from the pasted request."
    return result


__all__ = ["parse_captured_request"]
