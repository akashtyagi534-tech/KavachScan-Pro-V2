"""KavachScan Pro Max - Deep Website / H5 Recon Engine (v4.9.6).

Additive, non-destructive website recon:

  Engine 1  JS bundle fetch + ``.js.map`` source-map unpacking
  Engine 2  sensitive file / backup / admin path prober (soft-404 aware)
  Engine 3  GraphQL introspection + authorized test-ID IDOR check
  Engine 4  URL ranking lives in ``api_tamper_verifier.build_auto_fill_tamper_config``

Only public targets are fetched, only GET/POST-read probes are used, and no
third-party account is modified.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from urllib.parse import quote, urljoin, urlparse

import httpx
from scanner.onion_privacy_router import create_stealthed_async_client

from scanner.secrets_engine import mask_secret
from scanner.unified_chain_audit import AUTO_EXTRACT_IGNORE_SUFFIXES
from scanner.web_auditor import is_public_target, normalize_url

SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")
ROUTE_RE = re.compile(
    r"[\"'`](/(?:api|v\d+|admin|internal|staging|graphql)[A-Za-z0-9_./?=&:\-{}$]{1,140})[\"'`]",
    re.IGNORECASE,
)
WS_RE = re.compile(r"wss?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%\-]{4,300}")
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%\-]{4,300}")
KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|client[_-]?secret)"
    r"[\"']?\s*[:=]\s*[\"']([A-Za-z0-9._~+/\-]{12,200})[\"']"
)
MONEY_HINTS = (
    "wallet", "balance", "recharge", "deposit", "withdraw", "payout", "claim",
    "bonus", "order", "pay", "game", "bet", "spin", "user", "login", "auth",
)
IGNORE_EXTENSIONS = (
    ".dtd", ".xsd", ".xsl", ".xslt", ".svg", ".ttf", ".otf", ".png", ".jpg",
    ".jpeg", ".gif", ".webp", ".mp3", ".ogg", ".ico", ".woff", ".woff2",
)
IGNORE_PATH_PARTS = ("/licenses/", "/schemas/", "/tr/", "/xml/", "/schema/")
PROBE_PATHS = (
    "/.env", "/.git/config", "/swagger.json", "/v2/api-docs", "/openapi.json",
    "/graphql", "/admin", "/admin/login", "/dashboard", "/phpinfo.php",
    "/server-status", "/backup.zip", "/robots.txt", "/sitemap.xml",
)


def _is_noise_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    return any(h == suffix or h.endswith("." + suffix) for suffix in AUTO_EXTRACT_IGNORE_SUFFIXES)


def _ignore_url(url: str) -> bool:
    text = (url or "").strip()
    if not text:
        return True
    low = text.lower()
    if any(low.split("?")[0].endswith(ext) for ext in IGNORE_EXTENSIONS):
        return True
    if any(part in low for part in IGNORE_PATH_PARTS):
        return True
    try:
        host = (urlparse(text).hostname or "").lower()
    except Exception:
        return True
    return not host or _is_noise_host(host)


def _unique(values) -> list[str]:
    out: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def _rank(url: str) -> int:
    low = (url or "").lower()
    if any(h in low for h in ("recharge", "deposit", "order", "claim", "bonus", "withdraw", "pay")):
        return 0
    if any(h in low for h in ("wallet", "balance")):
        return 1
    if any(h in low for h in ("login", "auth", "otp", "token")):
        return 2
    if "/api/" in low or "/v1/" in low or "/v2/" in low:
        return 3
    return 4


def _finding(
    title_en: str,
    title_hi: str,
    severity: str,
    location: str,
    evidence: str,
    risk_en: str,
    risk_hi: str,
    fix: str,
    category: str = "Web Recon",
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
        "deep_rule_key": "deep_web_recon",
    }


async def _fetch(
    client: httpx.AsyncClient,
    url: str,
    headers: dict | None = None,
    max_bytes: int = 3_000_000,
) -> httpx.Response | None:
    try:
        if not url.lower().startswith(("http://", "https://")):
            return None
        allowed, _resolved, _reason = is_public_target(normalize_url(url))
        if not allowed:
            return None
        return await client.get(url, headers=headers or {}, follow_redirects=True)
    except Exception:
        return None


def _same_site(base: str, candidate: str) -> bool:
    try:
        b = urlparse(base)
        c = urlparse(candidate)
    except Exception:
        return False
    if c.scheme not in ("http", "https"):
        return False
    bh = (b.hostname or "").lower()
    ch = (c.hostname or "").lower()
    return bool(ch) and (ch == bh or ch.endswith("." + bh) or bh.endswith("." + ch))


def _body_signature(text: str) -> tuple[int, str]:
    clean = re.sub(r"\s+", " ", text or "")[:200_000]
    return len(clean), hashlib.sha256(clean.encode("utf-8", errors="ignore")).hexdigest()


async def run_deep_web_recon(
    target_url: str,
    auth_token: str = "",
    secondary_test_token: str = "",
    authorized: bool = True,
    max_scripts: int = 25,
    max_paths: int = 14,
) -> dict:
    """Run the four deep website recon engines against an authorized target."""
    if not authorized:
        raise ValueError("Authorization confirmation required for deep web recon")
    target = normalize_url(target_url)
    allowed, _resolved, reason = is_public_target(target)
    if not allowed:
        raise ValueError(f"target blocked: {reason}")

    parsed = urlparse(target)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    auth_headers = {"User-Agent": "KavachScan-Deep-Recon/4.9.6 (+authorized-read-only)"}
    if auth_token:
        token = auth_token.strip()
        if token.lower().startswith(("bearer ", "cookie:", "token:")):
            if token.lower().startswith("cookie:"):
                auth_headers["Cookie"] = token.split(":", 1)[1].strip()
            elif token.lower().startswith("token:"):
                auth_headers["token"] = token.split(":", 1)[1].strip()
            else:
                auth_headers["Authorization"] = token
        else:
            auth_headers["Authorization"] = f"Bearer {token}"
            auth_headers["token"] = token

    findings: list[dict] = []
    js_engine: dict = {
        "scripts_found": 0,
        "bundles_fetched": 0,
        "sourcemaps_found": [],
        "hidden_api_routes": [],
        "admin_paths": [],
        "websocket_endpoints": [],
        "client_keys_masked": [],
    }
    path_engine: dict = {"probed": 0, "exposed": [], "protected": [], "soft_404_filtered": 0}
    graphql_engine: dict = {"endpoint": "", "introspection": False, "types": 0, "mutations": []}
    idor_engine: dict = {"tested": False, "vulnerable": False, "detail": "secondary_test_token not provided"}

    timeout = httpx.Timeout(8.0, connect=5.0)
    async with create_stealthed_async_client(timeout=timeout, verify=True) as client:
        home = await _fetch(client, target, headers=auth_headers)
        html = home.text[:2_000_000] if home is not None and home.status_code == 200 else ""

        # ---- Engine 1: JS bundles + source maps -----------------------------
        script_urls: list[str] = []
        for src in SCRIPT_RE.findall(html):
            absolute = urljoin(target, src.strip())
            if absolute.startswith(("data:", "blob:")):
                continue
            if _same_site(target, absolute) or not _ignore_url(absolute):
                script_urls.append(absolute)
        script_urls = _unique(script_urls)[:max_scripts]
        js_engine["scripts_found"] = len(script_urls)

        discovered_routes: list[str] = []
        for script in script_urls:
            resp = await _fetch(client, script, headers=auth_headers)
            if resp is None or resp.status_code != 200:
                continue
            js_engine["bundles_fetched"] += 1
            code = resp.text[:3_000_000]
            sm = SOURCEMAP_RE.search(code)
            map_candidates = []
            if sm:
                map_candidates.append(urljoin(script, sm.group(1).strip()))
            map_candidates.append(script + ".map")
            for map_url in _unique(map_candidates)[:2]:
                map_resp = await _fetch(client, map_url, headers=auth_headers)
                if map_resp is None or map_resp.status_code != 200:
                    continue
                if '"sources"' in map_resp.text[:2000] and '"mappings"' in map_resp.text[:200_000]:
                    if map_url not in js_engine["sourcemaps_found"]:
                        js_engine["sourcemaps_found"].append(map_url)
                    try:
                        smap = map_resp.json()
                        for source in (smap.get("sources") or [])[:80]:
                            for route in ROUTE_RE.findall(str(source)):
                                discovered_routes.append(route)
                    except Exception:
                        pass
            for route in ROUTE_RE.findall(code):
                discovered_routes.append(route)
            for ws in WS_RE.findall(code):
                if ws not in js_engine["websocket_endpoints"] and not _ignore_url(ws.replace("wss://", "https://").replace("ws://", "http://")):
                    js_engine["websocket_endpoints"].append(ws)
            for match in KEY_RE.findall(code):
                masked = mask_secret(match)
                if masked not in js_engine["client_keys_masked"]:
                    js_engine["client_keys_masked"].append(masked)

        routes = _unique(discovered_routes)
        routes = [r if r.startswith("http") else origin + r for r in routes]
        routes.sort(key=_rank)
        js_engine["hidden_api_routes"] = routes[:60]
        js_engine["admin_paths"] = [r for r in routes if any(h in r.lower() for h in ("admin", "dashboard", "manage", "internal"))][:25]
        js_engine["websocket_endpoints"] = js_engine["websocket_endpoints"][:25]

        if js_engine["sourcemaps_found"]:
            findings.append(
                _finding(
                    "JavaScript Source Maps Publicly Accessible",
                    "JavaScript source maps public hain",
                    "Medium",
                    js_engine["sourcemaps_found"][0],
                    f"{len(js_engine['sourcemaps_found'])} .js.map file(s) reachable",
                    "Source maps restore original source, comments and internal API names.",
                    "Source maps se original source, comments aur internal API names restore ho jaate hain.",
                    "# Do not deploy .js.map files to production; strip sourceMappingURL in the release build.",
                    category="Web Recon",
                )
            )
        if js_engine["client_keys_masked"]:
            findings.append(
                _finding(
                    "Client-Side API Key / Token Material in JS Bundle",
                    "JS bundle me client-side API key / token material mila",
                    "High",
                    script_urls[0] if script_urls else target,
                    f"{len(js_engine['client_keys_masked'])} masked key(s): {', '.join(js_engine['client_keys_masked'][:4])}",
                    "Browser-visible secrets can be copied and replayed by any visitor.",
                    "Browser me dikhne wale secrets koi bhi visitor copy karke replay kar sakta hai.",
                    "# Move secrets server-side, rotate exposed keys and use short-lived scoped tokens.",
                    category="Exposed Secret / Password",
                )
            )

        # ---- Engine 2: sensitive file / admin path prober -------------------
        baseline_resp = await _fetch(
            client, origin + f"/kavach-soft-404-{secrets.token_hex(5)}", headers=auth_headers
        )
        baseline_status = baseline_resp.status_code if baseline_resp is not None else 404
        baseline_sig = _body_signature(baseline_resp.text) if baseline_resp is not None else (0, "")

        for path in PROBE_PATHS[:max_paths]:
            url = origin + path
            resp = await _fetch(client, url, headers=auth_headers)
            if resp is None:
                continue
            path_engine["probed"] += 1
            body = resp.text[:400_000]
            sig = _body_signature(body)
            informational = path in ("/robots.txt", "/sitemap.xml")
            if resp.status_code in (401, 403):
                path_engine["protected"].append({
                    "path": path, "status": resp.status_code, "url": url,
                })
                continue
            if resp.status_code != 200:
                continue
            if not informational and sig == baseline_sig:
                path_engine["soft_404_filtered"] += 1
                continue
            if not informational and baseline_status == 200:
                base_len = max(1, baseline_sig[0])
                if abs(sig[0] - base_len) / base_len < 0.12 and path not in ("/graphql",):
                    path_engine["soft_404_filtered"] += 1
                    continue
            marker = False
            low = body.lower()
            if path == "/.git/config":
                marker = "[core]" in low
            elif path == "/.env":
                marker = bool(re.search(r"(?m)^[A-Z0-9_]{3,}=", body)) and "<html" not in low[:2000]
            elif path in ("/swagger.json", "/v2/api-docs", "/openapi.json"):
                marker = '"paths"' in low or '"swagger"' in low or '"openapi"' in low
            elif path == "/graphql":
                marker = "graphql" in low or "query" in low
            elif path.startswith("/admin") or path == "/dashboard":
                marker = not any(h in low for h in ("login", "sign in", "password")) or len(body) > 5000
            elif path == "/phpinfo.php":
                marker = "php version" in low
            elif path == "/server-status":
                marker = "apache server status" in low
            elif path == "/backup.zip":
                marker = resp.content[:4] == b"PK\x03\x04"
            elif informational:
                marker = True
            if not marker:
                path_engine["soft_404_filtered"] += 1
                continue
            entry = {
                "path": path,
                "url": url,
                "status": resp.status_code,
                "content_type": str(resp.headers.get("content-type") or "").split(";")[0],
                "size": len(resp.content or b""),
                "evidence": body[:160].replace("\n", " "),
            }
            path_engine["exposed"].append(entry)
            if not informational:
                findings.append(
                    _finding(
                        f"Sensitive Path Exposed: {path}",
                        f"Sensitive path exposed: {path}",
                        "Critical" if path in ("/.env", "/.git/config") else "High",
                        url,
                        f"HTTP 200, {entry['size']} bytes, {entry['content_type']}",
                        "Internal config, backups or admin surfaces are readable by anyone.",
                        "Internal config, backup ya admin surface kisi ke liye bhi readable hai.",
                        "# Block the path at the edge, remove the file from the deployed artifact and rotate any leaked secret.",
                    )
                )

        # ---- Engine 3a: GraphQL introspection -------------------------------
        graphql_url = origin + "/graphql"
        try:
            gql_resp = await client.post(
                graphql_url,
                headers={**auth_headers, "Content-Type": "application/json"},
                json={"query": "query { __schema { queryType { name } mutationType { name } types { name kind } } }"},
            )
            if gql_resp.status_code == 200:
                payload = gql_resp.json()
                schema = ((payload or {}).get("data") or {}).get("__schema")
                if isinstance(schema, dict):
                    graphql_engine["endpoint"] = graphql_url
                    graphql_engine["introspection"] = True
                    types = schema.get("types") or []
                    graphql_engine["types"] = len(types)
                    graphql_engine["mutations"] = [
                        str(t.get("name")) for t in types
                        if isinstance(t, dict) and "mutation" in str(t.get("name", "")).lower()
                    ][:20]
                    findings.append(
                        _finding(
                            "GraphQL Introspection Enabled",
                            "GraphQL introspection enabled hai",
                            "Medium",
                            graphql_url,
                            f"{len(types)} types exposed via __schema",
                            "Introspection reveals every query and mutation, including wallet/admin operations.",
                            "Introspection se har query aur mutation dikh jaati hai, including wallet/admin operations.",
                            "# Disable introspection in production and require role-based authz per resolver.",
                            category="API & GraphQL Deep Checks",
                        )
                    )
        except Exception:
            pass

        # ---- Engine 3b: authorized test-ID IDOR check -----------------------
        if secondary_test_token:
            idor_engine["tested"] = True
            idor_engine["detail"] = "no user/profile endpoint discovered"
            candidates = [
                r for r in routes if any(h in r.lower() for h in ("user", "profile", "account"))
            ][:5] or ["/api/user/profile", "/api/profile", "/api/v1/user/profile"]
            primary_headers = dict(auth_headers)
            if auth_token:
                primary_headers["Authorization"] = (
                    auth_token if auth_token.lower().startswith("bearer ") else f"Bearer {auth_token}"
                )
            secondary_headers = dict(auth_headers)
            secondary_headers["Authorization"] = (
                secondary_test_token
                if secondary_test_token.lower().startswith("bearer ")
                else f"Bearer {secondary_test_token}"
            )
            secondary_id = ""
            for endpoint in candidates:
                url = endpoint if endpoint.startswith("http") else origin + endpoint
                sec = await _fetch(client, url, headers=secondary_headers)
                if sec is None or sec.status_code != 200:
                    continue
                try:
                    obj = sec.json()
                except Exception:
                    continue
                flat = json.dumps(obj)[:20_000]
                found = re.search(r'"(?:user_id|uid|account_id|id)"\s*:\s*"?([A-Za-z0-9_-]{1,40})', flat)
                if found:
                    secondary_id = found.group(1)
                    break
            if secondary_id:
                idor_engine["secondary_id_masked"] = (
                    f"{secondary_id[:3]}***" if len(secondary_id) > 3 else "***"
                )
                for endpoint in candidates:
                    url = endpoint if endpoint.startswith("http") else origin + endpoint
                    if "user_id=" in url:
                        url = re.sub(r"user_id=[^&]*", f"user_id={quote(secondary_id)}", url)
                    else:
                        url = url + ("&" if "?" in url else "?") + f"user_id={quote(secondary_id)}"
                    primary = await _fetch(client, url, headers=primary_headers)
                    idor_engine["last_probe"] = {
                        "url": url,
                        "status": primary.status_code if primary is not None else 0,
                    }
                    if primary is None or primary.status_code != 200:
                        continue
                    if secondary_id in primary.text[:50_000]:
                        idor_engine["vulnerable"] = True
                        idor_engine["detail"] = f"primary token read secondary user id {secondary_id[:3]}*** via {endpoint}"
                        findings.append(
                            _finding(
                                "IDOR: Authorized Test Token Read Another Test User Object",
                                "IDOR: authorized test token ne dusre test user ka object read kiya",
                                "Critical",
                                url,
                                f"Secondary test user id {secondary_id[:3]}*** returned to the primary token",
                                "Object ownership is not enforced, so any user id can be swapped.",
                                "Object ownership enforce nahi hui, isliye user id swap karne se dusra user data milega.",
                                "# Enforce row ownership (record.user_id == token.sub) on every object read.",
                                category="API & GraphQL Deep Checks",
                            )
                        )
                        break
                if not idor_engine["vulnerable"]:
                    idor_engine["detail"] = "secondary object id was not readable with the primary token"

    all_urls = _unique(
        js_engine["hidden_api_routes"]
        + js_engine["websocket_endpoints"]
        + [entry["url"] for entry in path_engine["exposed"]]
    )
    all_urls.sort(key=_rank)

    return {
        "ok": True,
        "target_url": target,
        "origin": origin,
        "engines": {
            "js_bundles": js_engine,
            "path_prober": path_engine,
            "graphql": graphql_engine,
            "idor": idor_engine,
        },
        "discovered_urls": all_urls[:120],
        "findings": findings,
        "server_fix_hi": (
            "Source maps production se hatao, secrets ko server-side shift karo, sensitive paths edge par block karo, "
            "GraphQL introspection off karo aur object-level ownership enforce karo."
        ),
        "server_fix_en": (
            "Strip source maps from production, move secrets server-side, block sensitive paths at the edge, "
            "disable GraphQL introspection and enforce object-level ownership."
        ),
    }
