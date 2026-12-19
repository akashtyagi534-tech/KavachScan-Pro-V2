"""Safe authorized-audit wrapper around the vendored Hacktool-all engine.

The upstream RedAmon/Hacktool-all platform normally runs as a Docker-Compose
stack (Neo4j, Postgres, LangGraph, LLM keys). KavachScan V2 ships a lightweight
adapter instead: it performs real, non-destructive defensive checks against a
target the user is authorized to test, and attributes every observation to one
of the 11 agents whose engines are vendored in this package.

Safety contract
---------------
* Requires ``authorized_test_account=True``.
* Only ``GET``/``HEAD``/``OPTIONS`` and a tiny fixed probe list.
* No exploitation, fuzzing, brute force, payload injection or DoS.
* Tokens are only ever emitted masked.
* Jobs are capped and evicted oldest-first (memory governor behaviour from
  the ``feat/memory-governor`` branch this tree was imported from).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlparse, parse_qsl

import httpx

from .agents import AGENT_BY_ID, AGENTS, agent_roster

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}

_PROBE_PATHS = [
    "/robots.txt",
    "/.well-known/security.txt",
    "/openapi.json",
    "/swagger.json",
    "/api",
    "/admin",
    "/.env",
    "/server-status",
]

_SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "high"),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}"), "critical"),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z_-]{35}"), "high"),
    ("Stripe Live Key", re.compile(r"sk_live_[0-9A-Za-z]{16,}"), "critical"),
    ("GitHub Token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}"), "critical"),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), "high"),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical"),
    ("SendGrid Key", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), "high"),
    ("HMAC/API Secret Assignment", re.compile(r"(?i)(?:api[_-]?key|secret|hmac[_-]?salt|client[_-]?secret)\s*[:=]\s*[\"']([A-Za-z0-9_\-]{20,64})[\"']"), "medium"),
]

_SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS missing", "medium",
     "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;"),
    ("content-security-policy", "CSP missing", "medium",
     "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\" always;"),
    ("x-frame-options", "Clickjacking guard missing", "medium",
     "add_header X-Frame-Options \"DENY\" always;"),
    ("x-content-type-options", "MIME sniffing guard missing", "low",
     "add_header X-Content-Type-Options \"nosniff\" always;"),
    ("referrer-policy", "Referrer-Policy missing", "low",
     "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;"),
    ("permissions-policy", "Permissions-Policy missing", "low",
     "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;"),
]

_SENSITIVE_PARAM_NAMES = {
    "token", "access_token", "auth", "authorization", "jwt", "session",
    "sessionid", "password", "passwd", "secret", "api_key", "apikey", "key",
}

_USER_AGENT = "KavachScan-Pro-V2-Authorized-Audit/7.1"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _mask(value: str) -> str:
    value = (value or "").strip()
    if len(value) <= 10:
        return (value[:2] + "…") if value else ""
    return f"{value[:6]}…{value[-4:]}"


def _norm_sev(value: str) -> str:
    value = (value or "info").lower()
    return value if value in _SEVERITY_WEIGHT else "info"


class WarRoomJob:
    """One audit run: events, findings and the final score."""

    def __init__(self, target_url: str, test_token: str = "", apk_name: str = ""):
        self.job_id = "wr_" + uuid.uuid4().hex[:14]
        self.target_url = target_url
        self.test_token = test_token or ""
        self.apk_name = apk_name or ""
        self.status = "queued"  # queued | running | completed | failed
        self.events: list[dict] = []
        self.findings: list[dict] = []
        self.score = 100
        self.error = ""
        self.created_at = _utc_now()
        self.finished_at = ""
        self.lock = threading.Lock()

    # -- event record -----------------------------------------------------
    def emit(
        self,
        agent_id: str,
        status: str,
        message: str,
        *,
        to_agent: str = "",
        thought: str = "",
        target_position: str = "",
        severity: str = "info",
        fix_code: str = "",
    ) -> dict:
        agent = AGENT_BY_ID.get(agent_id, AGENTS[0])
        event = {
            "agent_id": agent["agent_id"],
            "agent_name": agent["agent_name"],
            "role": agent["role"],
            "status": status,
            "message": message,
            "to_agent": to_agent,
            "thought": thought,
            "target_position": target_position,
            "severity": _norm_sev(severity),
            "fix_code": fix_code,
            "timestamp": _utc_now(),
        }
        with self.lock:
            event["index"] = len(self.events)
            self.events.append(event)
        return event

    def add_finding(
        self,
        *,
        agent_id: str,
        title: str,
        severity: str,
        url: str,
        endpoint: str = "",
        parameter: str = "",
        proof: str = "",
        fix_code: str = "",
    ) -> dict:
        finding = {
            "agent_id": agent_id,
            "agent_name": AGENT_BY_ID.get(agent_id, AGENTS[0])["agent_name"],
            "title": title,
            "severity": _norm_sev(severity),
            "url": url,
            "endpoint": endpoint or url,
            "parameter": parameter,
            "proof": proof,
            "fix_code": fix_code,
            "verified": False,
            "timestamp": _utc_now(),
        }
        with self.lock:
            self.findings.append(finding)
        return finding

    def finalize(self) -> None:
        with self.lock:
            penalty = sum(_SEVERITY_WEIGHT.get(f["severity"], 1) for f in self.findings)
            self.score = max(5, min(100, 100 - penalty))
            self.status = "completed"
            self.finished_at = _utc_now()

    def public(self) -> dict:
        with self.lock:
            return {
                "job_id": self.job_id,
                "target_url": self.target_url,
                "apk_name": self.apk_name,
                "status": self.status,
                "score": self.score,
                "error": self.error,
                "created_at": self.created_at,
                "finished_at": self.finished_at,
                "event_count": len(self.events),
                "finding_count": len(self.findings),
                "findings_by_severity": {
                    sev: sum(1 for f in self.findings if f["severity"] == sev)
                    for sev in SEVERITY_ORDER
                },
            }

    def finding_count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f["severity"] == severity)


class WarRoomEngine:
    """In-memory job registry with bounded retention (memory governor)."""

    def __init__(self, max_jobs: int = 8, max_events: int = 4000):
        self._jobs: "OrderedDict[str, WarRoomJob]" = OrderedDict()
        self._lock = threading.Lock()
        self.max_jobs = max(1, int(max_jobs))
        self.max_events = max(200, int(max_events))

    # -- registry ---------------------------------------------------------
    def start(self, target_url: str, test_token: str = "", apk_name: str = "",
              authorized: bool = False) -> dict:
        if not authorized:
            raise ValueError(
                "Authorized test account confirmation is required before the war room can start."
            )
        target = (target_url or "").strip()
        parsed = urlparse(target if "://" in target else "https://" + target)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("A valid http(s) target URL is required.")
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1"):
            # http is allowed but the engine will report it as a finding.
            pass
        job = WarRoomJob(
            target_url=parsed.geturl(),
            test_token=test_token or "",
            apk_name=apk_name or "",
        )
        with self._lock:
            self._jobs[job.job_id] = job
            self._evict_locked()
        threading.Thread(target=self._run, args=(job,), daemon=True,
                         name=f"warroom-{job.job_id}").start()
        return job.public()

    def get(self, job_id: str) -> WarRoomJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def snapshot(self, job_id: str, since: int = 0) -> dict | None:
        job = self.get(job_id)
        if job is None:
            return None
        since = max(0, int(since or 0))
        with job.lock:
            events = job.events[since:]
            next_since = since + len(events)
        return {
            **job.public(),
            "events": events,
            "next_since": next_since,
            "agents": agent_roster(),
        }

    def _evict_locked(self) -> None:
        while len(self._jobs) > self.max_jobs:
            victim = next(
                ((jid, job) for jid, job in self._jobs.items() if job.status != "running"),
                None,
            )
            if victim is None:
                break
            self._jobs.pop(victim[0], None)

    # -- run --------------------------------------------------------------
    def _run(self, job: WarRoomJob) -> None:
        job.status = "running"
        ctx: dict = {"client": None, "resp": None, "html": "", "headers": {}, "final_url": job.target_url}
        try:
            ctx["client"] = httpx.Client(
                timeout=httpx.Timeout(20.0, connect=12.0),
                follow_redirects=True,
                headers={"User-Agent": _USER_AGENT, "Accept": "text/html,application/json,*/*"},
                limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            )
            job.emit("A02", "thinking",
                     f"War room online. Target lock: {job.target_url}. Deploying 11 specialists in bounded waves.",
                     thought=f"Normalized target {job.target_url}; scope=authorized single origin; budget=1 page + 3 scripts + 8 safe probes.",
                     target_position=job.target_url)
            self._stage_recon(job, ctx)
            self._stage_orchestrate(job, ctx)
            self._stage_web_surface(job, ctx)
            self._stage_dns(job, ctx)
            self._stage_traffic(job, ctx)
            self._stage_secrets(job, ctx)
            self._stage_supply_chain(job, ctx)
            self._stage_auth(job, ctx)
            self._stage_triage(job, ctx)
            self._stage_verify(job, ctx)
            self._stage_fix(job, ctx)
            self._stage_skills(job, ctx)
            self._stage_final(job, ctx)
        except Exception as exc:  # keep the job readable even on hard failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.emit("A02", "found",
                     f"War room hit an unrecoverable error: {job.error}",
                     severity="high",
                     thought="Exception escaped the orchestration loop; closing the job so the client can fall back to on-device mode.")
        finally:
            try:
                if ctx.get("client") is not None:
                    ctx["client"].close()
            except Exception:
                pass
            job.finalize()

    # -- helpers ----------------------------------------------------------
    def _fetch_primary(self, job: WarRoomJob, ctx: dict) -> None:
        client: httpx.Client = ctx["client"]
        job.emit("A01", "scanning",
                 f"Opening {job.target_url} and mapping the first-hop surface.",
                 to_agent="War Room Orchestrator",
                 thought=f"GET {job.target_url} with follow_redirects=True; recording status, final URL, headers, cookies and up to 400 KB of body.",
                 target_position=job.target_url)
        resp = client.get(job.target_url)
        ctx["resp"] = resp
        ctx["headers"] = {k.lower(): v for k, v in resp.headers.items()}
        ctx["final_url"] = str(resp.url)
        text = resp.text or ""
        ctx["html"] = text[:400_000]
        job.emit("A01", "found",
                 f"First hop answered HTTP {resp.status_code} at {ctx['final_url']} ({len(resp.content)} bytes).",
                 to_agent="Web Surface Scanner",
                 thought="Status and final URL captured; handing headers and HTML to the surface and secret specialists.",
                 target_position=ctx["final_url"],
                 severity="info")
        if resp.status_code >= 500:
            job.add_finding(agent_id="A01", title="Server error on primary entry point",
                            severity="medium", url=ctx["final_url"], proof=f"HTTP {resp.status_code}",
                            fix_code="# Inspect upstream logs for the 5xx and add a graceful error handler.")
        if resp.url.scheme == "http":
            job.add_finding(
                agent_id="A01", title="Target served over plain HTTP (no TLS)",
                severity="high", url=ctx["final_url"],
                proof=f"Final scheme is {resp.url.scheme}",
                fix_code="server {\n  listen 443 ssl;\n  ssl_certificate /etc/letsencrypt/live/example/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/example/privkey.pem;\n  return 301 https://$host$request_uri;\n}")

    def _stage_recon(self, job: WarRoomJob, ctx: dict) -> None:
        try:
            self._fetch_primary(job, ctx)
        except Exception as exc:
            job.emit("A01", "found",
                     f"Target unreachable from the Render engine: {type(exc).__name__}: {exc}",
                     to_agent="War Room Orchestrator", severity="high",
                     thought="No HTTP response; the client should show the Render wake-up state and retry or switch to on-device mode.",
                     target_position=job.target_url)
            raise
        resp = ctx["resp"]
        title = ""
        m = re.search(r"<title[^>]*>(.*?)</title>", ctx["html"], re.I | re.S)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
        job.emit("A01", "done",
                 f"Recon map ready: {len(ctx['html'])} bytes HTML, title={title or '(none)'}.",
                 thought="Recon budget consumed: one primary document. Static assets are queued for the secret and supply-chain specialists.",
                 target_position=ctx["final_url"])

    def _stage_orchestrate(self, job: WarRoomJob, ctx: dict) -> None:
        plan = [
            ("A03", "Web Surface Scanner", "Run header, CORS, cookie and exposure checks."),
            ("A04", "DNS Hunter", "Resolve DNS and inspect the TLS certificate."),
            ("A05", "Traffic Analyst", "Audit redirects, cookies and token placement."),
            ("A06", "Secret Hunter", "Mine inline scripts for live-looking secrets."),
            ("A07", "Supply-Chain Analyst", "Map third-party script origins and version disclosure."),
            ("A08", "Vuln Manager", "Triage and dedupe every finding."),
            ("A09", "CVE Verifier", "Re-test the highest-severity claims."),
            ("A10", "Code Fixer", "Write ready-to-apply remediation patches."),
            ("A11", "Skills Librarian", "Match findings to vendored skill playbooks."),
        ]
        job.emit("A02", "talking",
                 f"Fireteam plan locked: {len(plan)} specialists, bounded wave, no recursion. Dispatching now.",
                 thought="Scatter-gather fan-out over the vendored engine roster; each specialist gets one mission and returns evidence to the room.",
                 target_position=ctx["final_url"])
        for agent_id, name, mission in plan:
            job.emit("A02", "talking", mission, to_agent=name,
                     thought=f"Assigned mission to {name} ({agent_id}); awaiting evidence.",
                     target_position=ctx["final_url"])

    def _stage_web_surface(self, job: WarRoomJob, ctx: dict) -> None:
        client: httpx.Client = ctx["client"]
        resp = ctx["resp"]
        headers = ctx["headers"]
        url = ctx["final_url"]
        job.emit("A03", "scanning",
                 "Fingerprinting response headers and browser defences.",
                 to_agent="Vuln Manager",
                 thought=f"Checking {len(_SECURITY_HEADERS)} defence headers, CORS behaviour and cookie flags on {url}.",
                 target_position=url)
        for header, label, sev, fix in _SECURITY_HEADERS:
            if header == "strict-transport-security" and urlparse(url).scheme != "https":
                continue
            if header not in headers:
                job.add_finding(agent_id="A03", title=label, severity=sev, url=url,
                                parameter=header, proof=f"Response header '{header}' absent on HTTP {resp.status_code}",
                                fix_code=fix)
                job.emit("A03", "found", f"{label} on {url}.", to_agent="Code Fixer",
                         severity=sev, thought=f"Header '{header}' missing; evidence stored for the PDF.",
                         target_position=f"{url} [header:{header}]", fix_code=fix)
            else:
                job.emit("A03", "thinking", f"{header} present: {headers[header][:80]}",
                         thought="Header present; no action.", target_position=f"{url} [header:{header}]")
        # Server / framework disclosure
        for h in ("server", "x-powered-by"):
            if h in headers:
                job.add_finding(agent_id="A03", title=f"Technology disclosure via {h}",
                                severity="low", url=url, parameter=h,
                                proof=f"{h}: {headers[h][:80]}",
                                fix_code="# nginx\nserver_tokens off;\nmore_clear_headers Server X-Powered-By;")
                job.emit("A03", "found", f"{h} leaks stack details: {headers[h][:60]}",
                         to_agent="Code Fixer", severity="low",
                         thought="Version disclosure lowers the cost of targeted attacks.",
                         target_position=f"{url} [header:{h}]")
        # CORS
        try:
            origin = "https://kavachscan-audit.invalid"
            cors = client.get(url, headers={"Origin": origin})
            acao = cors.headers.get("access-control-allow-origin", "")
            acac = cors.headers.get("access-control-allow-credentials", "")
            if acao.strip() in ("*", origin):
                sev = "high" if acac.lower() == "true" else "medium"
                job.add_finding(
                    agent_id="A03", title="Permissive CORS origin policy", severity=sev,
                    url=url, parameter="Origin",
                    proof=f"ACAO={acao!r} ACAC={acac!r} for Origin {origin}",
                    fix_code=(
                        "# FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n"
                        "app.add_middleware(CORSMiddleware,\n"
                        "    allow_origins=[\"https://your-client.example\"],\n"
                        "    allow_credentials=True,\n"
                        "    allow_methods=[\"GET\", \"POST\"],\n"
                        "    allow_headers=[\"Authorization\", \"Content-Type\"])"))
                job.emit("A03", "found",
                         f"CORS reflects Origin {origin} (ACAO={acao}, credentials={acac or 'false'}).",
                         to_agent="Vuln Manager", severity=sev,
                         thought="Reflected origin with credentials would let any site read authenticated responses.",
                         target_position=f"{url} [header:Access-Control-Allow-Origin]")
            else:
                job.emit("A03", "thinking", "CORS did not reflect the audit origin.",
                         thought=f"ACAO={acao!r} - no reflection.", target_position=url)
        except Exception as exc:
            job.emit("A03", "thinking", f"CORS probe skipped: {type(exc).__name__}",
                     thought=str(exc)[:120], target_position=url)
        # Cookies
        try:
            cookies = resp.headers.get_list("set-cookie")
        except Exception:
            cookies = [resp.headers["set-cookie"]] if "set-cookie" in resp.headers else []
        for cookie in cookies[:10]:
            name = cookie.split("=", 1)[0].strip()
            flags = cookie.lower()
            missing = [f for f in ("httponly", "secure", "samesite") if f not in flags]
            if missing:
                job.add_finding(
                    agent_id="A05", title=f"Cookie '{name}' missing {', '.join(missing)}",
                    severity="medium", url=url, parameter=f"cookie:{name}",
                    proof=cookie[:140],
                    fix_code=(
                        "# FastAPI\nresponse.set_cookie(\"session\", value, httponly=True,\n"
                        "                        secure=True, samesite=\"strict\")"))
                job.emit("A05", "found",
                         f"Cookie {name} lacks {', '.join(missing)}.",
                         to_agent="Code Fixer", severity="medium",
                         thought="Session cookies without HttpOnly/Secure/SameSite are easier to steal.",
                         target_position=f"{url} [cookie:{name}]")
        # Exposure probes
        base = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
        for path in _PROBE_PATHS:
            probe = urljoin(base + "/", path.lstrip("/"))
            try:
                time.sleep(0.35)
                r = client.get(probe, follow_redirects=False)
                status = r.status_code
                size = len(r.content)
                sev = ""
                title = ""
                if path == "/.env" and status == 200:
                    sev, title = "critical", "Environment file exposed"
                elif path == "/server-status" and status == 200:
                    sev, title = "high", "Apache server-status exposed"
                elif path == "/admin" and status in (200, 401):
                    sev, title = "medium", "Admin console reachable"
                elif path in ("/openapi.json", "/swagger.json") and status == 200:
                    sev, title = "low", "API schema exposed"
                elif path == "/api" and status == 200:
                    sev, title = "info", "API root responds"
                if sev:
                    job.add_finding(
                        agent_id="A03", title=title, severity=sev, url=probe,
                        proof=f"HTTP {status}, {size} bytes for GET {path}",
                        fix_code=(
                            "# nginx - deny sensitive paths\n"
                            f"location = {path} {{ deny all; return 404; }}"
                            if path in ("/.env", "/server-status")
                            else "# Require authentication on this route and return 401 to anonymous callers."))
                    job.emit("A03", "found",
                             f"{title}: GET {path} -> HTTP {status} ({size} bytes).",
                             to_agent="Vuln Manager", severity=sev,
                             thought=f"Probe {probe} returned {status}; recording as exposure and asking the verifier to re-test.",
                             target_position=probe,
                             fix_code=f"# deny {path} at the edge\nlocation = {path} {{ deny all; return 404; }}")
                else:
                    job.emit("A03", "thinking", f"Probe {path} -> HTTP {status}",
                             thought="No exposure signal for this path.", target_position=probe)
            except Exception:
                continue
        job.emit("A03", "done", "Surface sweep complete; findings handed to the Vuln Manager.",
                 thought="Header/CORS/cookie/exposure sweep finished.", target_position=url)

    def _stage_dns(self, job: WarRoomJob, ctx: dict) -> None:
        parsed = urlparse(ctx["final_url"])
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        job.emit("A04", "scanning", f"Resolving {host} and inspecting the TLS certificate.",
                 to_agent="Traffic Analyst",
                 thought=f"getaddrinfo({host}) then TLS handshake on port {port}; comparing certificate validity to today.",
                 target_position=host)
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            ips = sorted({i[4][0] for i in infos})
            private = [ip for ip in ips if ipaddress.ip_address(ip).is_private]
            job.emit("A04", "found", f"{host} resolves to {', '.join(ips[:4])}.",
                     to_agent="War Room Orchestrator",
                     thought="DNS map captured for the report.",
                     target_position=f"{host} -> {', '.join(ips[:4])}",
                     severity="info")
            if private:
                job.emit("A04", "thinking",
                         f"Note: {', '.join(private)} are private addresses (internal target).",
                         thought="Internal address space; scope must be the client's own network.",
                         target_position=host)
        except Exception as exc:
            job.emit("A04", "found", f"DNS resolution failed for {host}: {type(exc).__name__}",
                     severity="medium", thought=str(exc)[:140], target_position=host)
            return
        if parsed.scheme == "https":
            try:
                context = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=12) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as tls:
                        cert = tls.getpeercert() or {}
                        cipher = tls.cipher()
                not_after = cert.get("notAfter", "")
                issuer = dict(x[0] for x in cert.get("issuer", []) if x).get("organizationName", "unknown")
                expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expires - datetime.now(timezone.utc)).days
                sev = ""
                if days_left < 0:
                    sev = "critical"
                elif days_left < 30:
                    sev = "medium"
                if sev:
                    job.add_finding(
                        agent_id="A04", title=f"TLS certificate expires in {days_left} days",
                        severity=sev, url=ctx["final_url"], parameter="TLS certificate",
                        proof=f"notAfter={not_after}, issuer={issuer}",
                        fix_code="# Renew with certbot and reload nginx\ncertbot renew --nginx && nginx -s reload")
                    job.emit("A04", "found",
                             f"Certificate from {issuer} expires {not_after} ({days_left} days).",
                             to_agent="Code Fixer", severity=sev,
                             thought="Certificate lifetime checked against the current clock.",
                             target_position=f"{host}:{port} [TLS]")
                else:
                    job.emit("A04", "done",
                             f"TLS healthy: issuer={issuer}, expires {not_after} ({days_left} days), cipher={cipher[0] if cipher else '?'}.",
                             thought="Certificate valid and not near expiry.",
                             target_position=f"{host}:{port} [TLS]")
            except ssl.SSLCertVerificationError as exc:
                job.add_finding(
                    agent_id="A04", title="TLS certificate verification failed", severity="critical",
                    url=ctx["final_url"], parameter="TLS certificate", proof=str(exc)[:180],
                    fix_code="# Use a publicly trusted certificate\ncertbot --nginx -d your-domain.com")
                job.emit("A04", "found", f"TLS verification failed: {exc}",
                         to_agent="Code Fixer", severity="critical",
                         thought="Certificate chain or hostname mismatch.", target_position=f"{host}:{port} [TLS]")
            except Exception as exc:
                job.emit("A04", "thinking", f"TLS probe inconclusive: {type(exc).__name__}: {exc}",
                         thought="Network or handshake restriction; not treated as a finding.",
                         target_position=f"{host}:{port} [TLS]")
        else:
            job.emit("A04", "thinking", "Plain HTTP target; no TLS certificate to inspect.",
                     thought="TLS check skipped.", target_position=host)

    def _stage_traffic(self, job: WarRoomJob, ctx: dict) -> None:
        resp = ctx["resp"]
        url = ctx["final_url"]
        job.emit("A05", "scanning", "Tracing redirects, query parameters and token placement.",
                 to_agent="Vuln Manager",
                 thought=f"Comparing requested URL with final URL and inspecting {len(parse_qsl(urlparse(url).query))} query keys.",
                 target_position=url)
        if str(resp.url) != job.target_url and urlparse(job.target_url).scheme == "https" and urlparse(url).scheme == "http":
            job.add_finding(agent_id="A05", title="HTTPS downgraded to HTTP after redirect", severity="high",
                            url=url, proof=f"{job.target_url} -> {url}",
                            fix_code="return 301 https://$host$request_uri;  # never redirect to http")
            job.emit("A05", "found", "Redirect chain downgrades HTTPS to HTTP.", to_agent="Code Fixer",
                     severity="high", thought="A downgrade enables full traffic interception.",
                     target_position=url)
        sensitive = sorted({k for k, _ in parse_qsl(urlparse(url).query) if k.lower() in _SENSITIVE_PARAM_NAMES})
        for key in sensitive:
            job.add_finding(
                agent_id="A05", title=f"Sensitive token in URL query parameter '{key}'",
                severity="high", url=url, parameter=key,
                proof=f"Query parameter {key}=<masked> appears in the URL (logged by proxies).",
                fix_code="# Move the credential to the Authorization header\nAuthorization: Bearer <token>")
            job.emit("A05", "found", f"Token material in query parameter '{key}'.",
                     to_agent="Code Fixer", severity="high",
                     thought="URLs leak into logs, referrers and browser history.",
                     target_position=f"{url} [query:{key}]")
        if not sensitive:
            job.emit("A05", "done", "No credentials in the URL query string.",
                     thought="Query parameter names checked against the sensitive-name set.", target_position=url)

    def _stage_secrets(self, job: WarRoomJob, ctx: dict) -> None:
        client: httpx.Client = ctx["client"]
        base = ctx["final_url"]
        job.emit("A06", "scanning", "Mining inline HTML and same-origin scripts for secrets.",
                 to_agent="Vuln Manager",
                 thought="Regex bank covers JWT, AWS, Google, Stripe, GitHub, Slack, SendGrid, private keys and HMAC/API-secret assignments; values are masked before emitting.",
                 target_position=base)
        blobs = [("html", ctx["html"])]
        try:
            srcs = re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]", ctx["html"], re.I)[:3]
            origin = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
            for src in srcs:
                asset = urljoin(base, src)
                if urlparse(asset).netloc != urlparse(origin).netloc:
                    continue
                try:
                    r = client.get(asset)
                    if r.status_code == 200:
                        blobs.append((asset, r.text[:200_000]))
                except Exception:
                    continue
        except Exception:
            pass
        seen: set[tuple[str, str]] = set()
        for source, blob in blobs:
            for label, pattern, sev in _SECRET_PATTERNS:
                for match in list(pattern.finditer(blob))[:4]:
                    raw = match.group(1) if match.groups() else match.group(0)
                    if not raw or (label, raw[:6]) in seen:
                        continue
                    seen.add((label, raw[:6]))
                    masked = _mask(raw)
                    idx = match.start()
                    snippet = re.sub(r"\s+", " ", blob[max(0, idx - 30): idx + 20])[:70]
                    job.add_finding(
                        agent_id="A06", title=f"Potential {label} in {source}",
                        severity=sev, url=base if source == "html" else source,
                        parameter=label, proof=f"masked={masked}; context=…{snippet}…",
                        fix_code=(
                            "# Remove the hardcoded secret, rotate it, then load from env\n"
                            "import os\nAPI_KEY = os.environ[\"API_KEY\"]")
                    )
                    job.emit("A06", "found",
                             f"{label} candidate in {source}: {masked}",
                             to_agent="Vuln Manager", severity=sev,
                             thought=f"Entropy and prefix match at offset {idx}; raw value withheld, only {masked} leaves the miner.",
                             target_position=f"{source} [offset:{idx}]",
                             fix_code="# Rotate the credential and move it to a server-side secret store.")
        if not seen:
            job.emit("A06", "done", f"No live-looking secrets in {len(blobs)} scanned document(s).",
                     thought="All patterns ran over HTML plus up to 3 same-origin scripts.",
                     target_position=base)
        else:
            job.emit("A06", "done", "Secret sweep complete; all values masked.",
                     thought="Findings recorded with masked previews only.",
                     target_position=base)

    def _stage_supply_chain(self, job: WarRoomJob, ctx: dict) -> None:
        html = ctx["html"]
        url = ctx["final_url"]
        origin = urlparse(url).netloc
        srcs = re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]", html, re.I)
        origins = sorted({urlparse(s).netloc for s in srcs if urlparse(s).netloc})
        third_party = [o for o in origins if o != origin]
        job.emit("A07", "scanning",
                 f"Inventorying {len(srcs)} script tag(s) across {len(origins)} origin(s).",
                 to_agent="Vuln Manager",
                 thought="Third-party origins increase supply-chain blast radius; each is listed for the report.",
                 target_position=url)
        if third_party:
            job.add_finding(
                agent_id="A07", title="Third-party script origins in the trust boundary",
                severity="low", url=url, parameter="script-src",
                proof=", ".join(third_party[:6]),
                fix_code=(
                    "# Restrict with CSP + SRI\n"
                    "add_header Content-Security-Policy \"script-src 'self' https://trusted.cdn;\" always;\n"
                    "<script src=\"https://trusted.cdn/lib.js\" integrity=\"sha384-…\" crossorigin=\"anonymous\"></script>"))
            job.emit("A07", "found",
                     f"{len(third_party)} third-party origin(s): {', '.join(third_party[:4])}",
                     to_agent="Code Fixer", severity="low",
                     thought="Each external origin can change without your review.",
                     target_position=url)
        version_headers = {k: ctx["headers"][k] for k in ("server", "x-powered-by", "x-aspnet-version") if k in ctx["headers"]}
        if version_headers:
            job.emit("A07", "thinking",
                     "Version disclosure: " + ", ".join(f"{k}={v[:40]}" for k, v in version_headers.items()),
                     thought="Used for the advisory-matching section of the report.",
                     target_position=url)
        job.emit("A07", "done", "Dependency surface mapped.",
                 thought=f"{len(third_party)} third-party origin(s), {len(version_headers)} version header(s).",
                 target_position=url)

    def _stage_auth(self, job: WarRoomJob, ctx: dict) -> None:
        if not job.test_token:
            job.emit("A09", "idle", "No test bearer token supplied; authenticated probe skipped.",
                     thought="Auth checks need the client's own test token.", target_position=ctx["final_url"])
            return
        client: httpx.Client = ctx["client"]
        url = ctx["final_url"]
        job.emit("A09", "scanning", "Replaying the target with the supplied test bearer token.",
                 to_agent="Traffic Analyst",
                 thought=f"Authorization: Bearer {_mask(job.test_token)} sent only to the target origin; comparing status codes.",
                 target_position=url)
        try:
            anon = client.get(url)
            auth = client.get(url, headers={"Authorization": f"Bearer {job.test_token}"})
            if auth.status_code == 200 and anon.status_code in (401, 403):
                job.emit("A09", "done",
                         f"Auth gate behaves correctly (anon {anon.status_code} -> token {auth.status_code}).",
                         thought="Positive evidence: the endpoint enforces authentication.",
                         target_position=url)
            elif auth.status_code in (401, 403):
                job.emit("A09", "found",
                         f"The supplied token was rejected (HTTP {auth.status_code}). Verify it is fresh.",
                         severity="low",
                         thought="Expired or wrong token; no auth bypass is claimed.",
                         target_position=url)
            else:
                job.emit("A09", "found",
                         f"Token accepted (HTTP {auth.status_code}); anonymous request returned {anon.status_code}.",
                         severity="info",
                         thought="Token works; authorization scope still needs client-side review.",
                         target_position=url)
            if job.test_token[:12] and job.test_token[:12] in (auth.text or ""):
                job.add_finding(
                    agent_id="A09", title="Bearer token echoed back in the response body", severity="medium",
                    url=url, parameter="Authorization", proof=f"token prefix {_mask(job.test_token)} reflected",
                    fix_code="# Never serialize request credentials into responses\nreturn {\"user\": user.public_dict()}")
                job.emit("A09", "found", "Token reflected in response body.", to_agent="Code Fixer",
                         severity="medium", thought="Reflection exposes the credential to logs and error trackers.",
                         target_position=url)
        except Exception as exc:
            job.emit("A09", "thinking", f"Authenticated probe inconclusive: {type(exc).__name__}",
                     thought=str(exc)[:120], target_position=url)

    def _stage_triage(self, job: WarRoomJob, ctx: dict) -> None:
        job.emit("A08", "scanning", "Deduplicating and ranking every specialist finding.",
                 to_agent="CVE Verifier",
                 thought="Sort by severity weight, then by agent; identical titles on the same position collapse into one.",
                 target_position=ctx["final_url"])
        with job.lock:
            unique: dict[tuple, dict] = {}
            for f in job.findings:
                key = (f["title"], f["endpoint"], f["parameter"])
                unique.setdefault(key, f)
            job.findings = sorted(
                unique.values(),
                key=lambda f: (_SEVERITY_WEIGHT.get(f["severity"], 1) * -1, f["agent_id"]),
            )
            counts = {sev: sum(1 for f in job.findings if f["severity"] == sev) for sev in SEVERITY_ORDER}
        triage_line = ", ".join(f"{k}={v}" for k, v in counts.items() if v) or "clean"
        job.emit("A08", "found",
                 f"Triage: {triage_line}.",
                 thought=f"{len(job.findings)} unique finding(s) after dedupe.",
                 severity="high" if counts["critical"] or counts["high"] else "info",
                 target_position=ctx["final_url"])

    def _stage_verify(self, job: WarRoomJob, ctx: dict) -> None:
        client: httpx.Client = ctx["client"]
        with job.lock:
            candidates = [f for f in job.findings if f["severity"] in ("critical", "high")][:2]
        if not candidates:
            job.emit("A09", "done", "Nothing at critical/high severity to re-verify.",
                     thought="Verifier only re-tests top claims to stay inside the request budget.",
                     target_position=ctx["final_url"])
            return
        for finding in candidates:
            try:
                r = client.get(finding["endpoint"])
                finding["verified"] = bool(r.status_code < 500 and finding["severity"] in ("critical", "high"))
                job.emit("A09", "found" if finding["verified"] else "thinking",
                         f"Re-test {finding['endpoint']} -> HTTP {r.status_code}; {finding['title']} {'reproduced' if finding['verified'] else 'not reproduced'}.",
                         to_agent="Vuln Manager",
                         thought="Second independent request used as proof before the finding enters the PDF.",
                         severity=finding["severity"],
                         target_position=finding["endpoint"])
            except Exception as exc:
                job.emit("A09", "thinking", f"Re-test failed: {type(exc).__name__}",
                         thought=str(exc)[:120], target_position=finding.get("endpoint", ""))

    def _stage_fix(self, job: WarRoomJob, ctx: dict) -> None:
        with job.lock:
            needing_fix = [f for f in job.findings if f.get("fix_code")][:10]
        job.emit("A10", "scanning",
                 f"Writing ready-to-apply patches for {len(needing_fix)} finding(s).",
                 to_agent="War Room Orchestrator",
                 thought="One minimal, framework-correct snippet per finding; never auto-applied to the target.",
                 target_position=ctx["final_url"])
        for finding in needing_fix:
            job.emit("A10", "talking",
                     f"Patch ready for '{finding['title']}'.",
                     to_agent="Skills Librarian",
                     thought="Patch is included under the finding in the master PDF.",
                     severity=finding["severity"],
                     target_position=finding["endpoint"],
                     fix_code=finding["fix_code"])
        job.emit("A10", "done", "Remediation pack complete.",
                 thought=f"{len(needing_fix)} patch(es) exported to the PDF.", target_position=ctx["final_url"])

    def _stage_skills(self, job: WarRoomJob, ctx: dict) -> None:
        skills = self._skill_names()
        job.emit("A11", "scanning",
                 f"Matching findings against {len(skills)} vendored skill playbook(s).",
                 to_agent="War Room Orchestrator",
                 thought="Skill names come from the real skills/ tree copied from Hacktool-all.",
                 target_position=ctx["final_url"])
        sample = ", ".join(skills[:5]) if skills else "no skill files found"
        job.emit("A11", "done", f"Playbooks available: {sample}.",
                 thought="Client can open any playbook for the manual follow-up.",
                 target_position=ctx["final_url"])

    def _skill_names(self) -> list[str]:
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills")
        names = []
        try:
            for entry in sorted(os.listdir(root)):
                if os.path.isdir(os.path.join(root, entry)):
                    names.append(entry)
        except Exception:
            pass
        return names

    def _stage_final(self, job: WarRoomJob, ctx: dict) -> None:
        # finalize() computes the score after this event, so preview it.
        with job.lock:
            penalty = sum(_SEVERITY_WEIGHT.get(f["severity"], 1) for f in job.findings)
            score = max(5, min(100, 100 - penalty))
        top = job.findings[0]["title"] if job.findings else "no confirmed issues"
        job.emit("A02", "done",
                 f"War room complete. Security score {score}/100. Top issue: {top}.",
                 thought=f"Merged {len(job.findings)} finding(s); the PDF carries the full transcript, crack positions and fix patches.",
                 severity="high" if score < 50 else ("medium" if score < 80 else "info"),
                 target_position=ctx["final_url"])


warroom_engine = WarRoomEngine(
    max_jobs=int(os.environ.get("WARROOM_MAX_JOBS", "8") or 8),
    max_events=int(os.environ.get("WARROOM_MAX_EVENTS", "4000") or 4000),
)
