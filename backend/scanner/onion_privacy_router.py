"""KavachScan Pro Max - v6.0.0 zero-touch Onion stealth router.

Additive module. Defaults are fully autonomous:

  * Tor 3-hop SOCKS5h transport (remote DNS, native ``.onion`` support),
  * 45-second ``SIGNAL NEWNYM`` circuit rotation daemon,
  * automatic rotation on new targets and HTTP 403/429,
  * zero-trace header scrubber with rotating browser User-Agents,
  * instant direct-hardened fallback while Tor bootstraps or if Tor is off.

Nothing here raises into the request path. If Tor, ``socksio`` or the control
cookie is unavailable, probes continue over a hardened direct transport so
``/api/health`` and every existing feature stay online.
"""

from __future__ import annotations

import asyncio
import os
import random
import socket
import threading
import time
from datetime import datetime, timezone

import httpx

ENGINE = "kavach-onion-stealth-router-v6.0.0"

TOR_SOCKS_HOST = os.environ.get("TOR_SOCKS_HOST", "127.0.0.1").strip() or "127.0.0.1"
TOR_SOCKS_PORT = int(os.environ.get("TOR_SOCKS_PORT", "9050"))
TOR_CONTROL_HOST = os.environ.get("TOR_CONTROL_HOST", "127.0.0.1").strip() or "127.0.0.1"
TOR_CONTROL_PORT = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
TOR_CONTROL_COOKIE = os.environ.get("TOR_CONTROL_COOKIE", "/tmp/tor/control_auth_cookie")
TOR_PROXY_URL = f"socks5://{TOR_SOCKS_HOST}:{TOR_SOCKS_PORT}"
# NOTE: httpx 0.27 accepts only the "socks5" scheme. Its SOCKS5 CONNECT sends
# the target *hostname* to the proxy (httpcore SOCKSProxy), so DNS is resolved
# remotely by Tor — the same leak protection as "socks5h", without the
# ValueError that "socks5h://" raises in httpx.Proxy.
AUTO_ROTATE_SECONDS = max(10, int(os.environ.get("ONION_AUTO_ROTATE_SECONDS", "45")))
NEW_TARGET_THROTTLE_SECONDS = 8.0

USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
)
ACCEPT_LANGUAGES = ("en-US,en;q=0.9", "en-GB,en;q=0.8", "en-IN,en;q=0.9,hi;q=0.6")

# Only identity/proxy-chain headers. X-Forwarded-Host / X-Original-URL are
# intentionally preserved because the audit suite uses them as test vectors.
_STRIP_HEADERS = {
    "x-forwarded-for",
    "x-real-ip",
    "via",
    "forwarded",
    "x-client-ip",
    "client-ip",
    "cf-connecting-ip",
    "true-client-ip",
    "x-originating-ip",
    "x-remote-ip",
    "x-remote-addr",
    "x-proxyuser-ip",
    "x-cluster-client-ip",
    "proxy-connection",
    "x-kavach-authorized-test",
}

_STATE_LOCK = threading.Lock()
_STATE = {
    "engine": ENGINE,
    "onion_enabled": True,
    "zero_trace_headers": True,
    "auto_rotate_seconds": AUTO_ROTATE_SECONDS,
    "auto_mode": True,
    "tor_ready": False,
    "socks_available": True,
    "transport": "starting",
    "circuit_hops": 3,
    "rotation_count": 0,
    "auto_rotation_count": 0,
    "rate_limit_rotations": 0,
    "manual_rotations": 0,
    "new_target_rotations": 0,
    "tor_loss_count": 0,
    "last_rate_limit_rotation_ts": 0.0,
    "sms_direct_fallbacks": 0,
    "requests_routed": 0,
    "last_rotation_ts": 0.0,
    "last_rotation_reason": "",
    "exit_ip": "",
    "exit_country": "",
    "exit_verified": False,
    "last_error": "",
    "last_target_host": "",
    "last_target_ts": 0.0,
    "started_at": datetime.now(timezone.utc).isoformat(),
}

_RUNNING = False
_LOOP_TASK: asyncio.Task | None = None
_ROTATE_EVENT: asyncio.Event | None = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _mask_ip(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    if ":" in text and text.count(":") >= 2:  # IPv6
        parts = text.split(":")
        return ":".join(parts[:3]) + ":****"
    parts = text.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.x.x"
    return text[:12] + "***"


def _check_port(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _read_control_cookie() -> bytes:
    candidates = (
        TOR_CONTROL_COOKIE,
        "/tmp/tor/control_auth_cookie",
        "/run/tor/control.authcookie",
        "/var/run/tor/control.authcookie",
    )
    for path in candidates:
        if not path:
            continue
        try:
            if os.path.exists(path):
                with open(path, "rb") as handle:
                    data = handle.read()
                if data:
                    return data
        except Exception:
            continue
    return b""


def _recv_control_reply(sock: socket.socket) -> bytes:
    data = b""
    while len(data) < 16384:
        try:
            chunk = sock.recv(4096)
        except Exception:
            break
        if not chunk:
            break
        data += chunk
        lines = data.split(b"\r\n")
        if any(line.startswith(b"250 ") for line in lines):
            break
        if any(line.startswith((b"5", b"4")) for line in lines):
            break
    return data


def _signal_newnym(timeout: float = 3.0) -> tuple[bool, str]:
    """Send SIGNAL NEWNYM over Tor ControlPort with cookie authentication."""
    if not _check_port(TOR_CONTROL_HOST, TOR_CONTROL_PORT, timeout=0.6):
        return False, "tor-control-port-unreachable"
    cookie = _read_control_cookie()
    try:
        with socket.create_connection(
            (TOR_CONTROL_HOST, TOR_CONTROL_PORT), timeout=timeout
        ) as sock:
            sock.settimeout(timeout)
            _recv_control_reply(sock)
            if cookie:
                sock.sendall(b"AUTHENTICATE " + cookie.hex().encode("ascii") + b"\r\n")
            else:
                sock.sendall(b'AUTHENTICATE ""\r\n')
            auth = _recv_control_reply(sock)
            if b"250" not in auth:
                return False, "tor-control-auth-failed"
            sock.sendall(b"SIGNAL NEWNYM\r\n")
            reply = _recv_control_reply(sock)
            if b"250" in reply:
                return True, ""
            return False, "tor-newnym-rejected"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:120]}"


def _client_kwargs(**kwargs) -> dict:
    kwargs.setdefault("timeout", httpx.Timeout(20.0, connect=10.0))
    return kwargs


async def _scrub_request(request: httpx.Request) -> None:
    """Automatic zero-trace scrub + browser UA rotation for every outbound probe.

    Must be ``async``: httpx awaits every request event hook, so a sync hook
    would raise ``TypeError: 'NoneType' object can't be awaited``.
    """
    try:
        for name in list(request.headers.keys()):
            low = name.lower()
            if low in _STRIP_HEADERS or low.startswith("x-kavach-"):
                try:
                    del request.headers[name]
                except Exception:
                    pass
        request.headers["user-agent"] = random.choice(USER_AGENTS)
        request.headers["accept-language"] = random.choice(ACCEPT_LANGUAGES)
        if "accept" not in request.headers:
            request.headers["accept"] = "application/json, text/plain, */*"
        with _STATE_LOCK:
            _STATE["requests_routed"] += 1
        note_new_target(str(request.url))
    except Exception:
        pass


async def _note_response(response: httpx.Response) -> None:
    try:
        if int(response.status_code or 0) in (403, 429):
            note_rate_limit(int(response.status_code), str(response.url))
    except Exception:
        pass


def create_stealthed_async_client(
    *,
    use_onion: bool = True,
    **kwargs,
) -> httpx.AsyncClient:
    """All outbound probes use the Tor 3-hop circuit when it is ready.

    ``use_onion=False`` forces a hardened direct client (still zero-trace
    headers + UA rotation) for authorised geo-fenced SMS-gateway fallback.
    Falls back to a hardened direct client while Tor bootstraps or if the
    SOCKS extra/daemon is unavailable.
    """
    kwargs = _client_kwargs(**kwargs)
    hooks = dict(kwargs.pop("event_hooks", {}) or {})
    request_hooks = list(hooks.get("request") or [])
    response_hooks = list(hooks.get("response") or [])
    request_hooks.append(_scrub_request)
    response_hooks.append(_note_response)
    kwargs["event_hooks"] = {
        "request": request_hooks,
        "response": response_hooks,
    }
    with _STATE_LOCK:
        use_tor = bool(use_onion and _STATE["onion_enabled"] and _STATE["tor_ready"])
    if use_tor and not _check_port(TOR_SOCKS_HOST, TOR_SOCKS_PORT, 0.25):
        # Tor daemon disappeared after bootstrap: do not send probes into a
        # black hole. Flip to hardened direct transport until the daemon is
        # reachable again, and record it so operators can see the gap.
        with _STATE_LOCK:
            if _STATE["tor_ready"]:
                _STATE["tor_loss_count"] += 1
                _STATE["last_error"] = "tor-lost-after-bootstrap; hardened fallback active"
            _STATE["tor_ready"] = False
            _STATE["transport"] = "direct-hardened-fallback"
        use_tor = False
    if use_tor:
        def _note_socks_failure(exc: Exception) -> None:
            with _STATE_LOCK:
                _STATE["socks_available"] = False
                _STATE["last_error"] = (
                    f"socks-client-fallback: {type(exc).__name__}: {str(exc)[:120]}"
                )

        client: httpx.AsyncClient | None = None
        try:
            client = httpx.AsyncClient(proxy=TOR_PROXY_URL, **kwargs)
        except TypeError:
            try:
                client = httpx.AsyncClient(proxies=TOR_PROXY_URL, **kwargs)
            except Exception as exc:
                _note_socks_failure(exc)
        except Exception as exc:
            _note_socks_failure(exc)
        if client is not None:
            with _STATE_LOCK:
                _STATE["socks_available"] = True
            return client
    return httpx.AsyncClient(**kwargs)


def note_new_target(url: str) -> None:
    """Rotate automatically when the scanner starts probing a new host."""
    try:
        host = (url or "").split("://", 1)[-1].split("/", 1)[0].split("@")[-1]
        host = host.split(":", 1)[0].lower().strip()
        if not host:
            return
        now = time.time()
        with _STATE_LOCK:
            previous = _STATE["last_target_host"]
            last_ts = _STATE["last_target_ts"]
            if host == previous and (now - last_ts) < NEW_TARGET_THROTTLE_SECONDS:
                return
            _STATE["last_target_host"] = host
            _STATE["last_target_ts"] = now
            if previous and host != previous:
                _STATE["new_target_rotations"] += 1
        request_rotation("new-target")
    except Exception:
        pass


def note_rate_limit(status: int, url: str = "") -> None:
    """Rotate circuits when a target rate-limits the scanner.

    Coalesced to at most one NEWNYM per 10s so a burst of 45x HTTP 429 does
    not thrash the Tor circuit (each NEWNYM needs fresh circuits).
    """
    try:
        now = time.time()
        should_rotate = False
        with _STATE_LOCK:
            _STATE["rate_limit_rotations"] += 1
            _STATE["last_error"] = f"rate-limited HTTP {int(status)}; circuit rotation queued"
            gap = now - float(_STATE.get("last_rate_limit_rotation_ts") or 0.0)
            if gap >= 10.0:
                _STATE["last_rate_limit_rotation_ts"] = now
                should_rotate = True
        if should_rotate:
            request_rotation(f"http-{int(status)}")
    except Exception:
        pass


def note_sms_direct_fallback() -> None:
    """v6.1.0 - authorised onboard fallback for geo-fenced SMS gateways.

    Called only after an Onion-first OTP/login probe is fully blocked by
    403/429/503/timeout/Tor-exit filtering. Visibility only; no target data.
    """
    try:
        with _STATE_LOCK:
            _STATE["sms_direct_fallbacks"] += 1
    except Exception:
        pass


def request_rotation(reason: str = "event") -> None:
    """Thread-safe non-blocking rotation request for the background daemon."""
    global _ROTATE_EVENT
    try:
        if _ROTATE_EVENT is None:
            return
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return
        _ROTATE_EVENT.set()
    except Exception:
        pass


async def _refresh_exit_identity() -> None:
    proxy = TOR_PROXY_URL
    exit_ip = ""
    verified = False
    error = ""
    try:
        async with httpx.AsyncClient(
            proxy=proxy, timeout=httpx.Timeout(12.0, connect=8.0)
        ) as client:
            try:
                response = await client.get("https://check.torproject.org/api/ip")
                if response.status_code < 400:
                    try:
                        data = response.json()
                    except ValueError:
                        data = {}
                    if isinstance(data, dict):
                        exit_ip = str(data.get("IP") or "").strip()
                        verified = bool(data.get("IsTor"))
            except Exception as exc:
                error = f"tor-exit-api: {type(exc).__name__}"
            if not exit_ip:
                # Some exit nodes get an HTML challenge from check.torproject.
                for probe in (
                    "https://api.ipify.org?format=json",
                    "https://icanhazip.com",
                ):
                    try:
                        response = await client.get(probe)
                        if response.status_code >= 400:
                            continue
                        text = ""
                        if probe.endswith("json"):
                            try:
                                payload = response.json()
                                text = str(payload.get("ip") or "").strip()
                            except ValueError:
                                text = ""
                        else:
                            text = response.text.strip()
                        if text and len(text) <= 64:
                            exit_ip = text
                            break
                    except Exception:
                        continue
    except Exception as exc:
        error = f"tor-exit-check: {type(exc).__name__}"
    if not exit_ip:
        with _STATE_LOCK:
            _STATE["last_error"] = error or "exit-check-via-tor: no-ip"
        return
    country = ""
    if exit_ip:
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(6.0, connect=4.0)) as client:
                response = await client.get(f"https://ipapi.co/{exit_ip}/json/")
                if response.status_code < 400:
                    data = response.json()
                    country = str(
                        data.get("country_name") or data.get("country") or ""
                    ).strip()[:48]
        except Exception:
            country = ""
    with _STATE_LOCK:
        _STATE["exit_ip"] = exit_ip
        _STATE["exit_country"] = country
        _STATE["exit_verified"] = verified
        if exit_ip:
            _STATE["last_error"] = ""


async def rotate_now(reason: str = "manual") -> dict:
    """Signal NEWNYM and refresh exit identity without blocking the event loop."""
    with _STATE_LOCK:
        if not _STATE["onion_enabled"]:
            return {"ok": False, "reason": "onion-disabled"}
    ok, error = await asyncio.to_thread(_signal_newnym)
    with _STATE_LOCK:
        if ok:
            _STATE["rotation_count"] += 1
            _STATE["last_rotation_ts"] = time.time()
            _STATE["last_rotation_reason"] = reason
            if reason == "manual":
                _STATE["manual_rotations"] += 1
            elif reason in ("auto", "bootstrap"):
                _STATE["auto_rotation_count"] += 1
        else:
            _STATE["last_error"] = error or "rotation-failed"
    if ok:
        try:
            await _refresh_exit_identity()
        except Exception:
            pass
    return {
        "ok": ok,
        "reason": reason,
        "rotation_count": get_onion_status()["rotation_count"],
        "error": "" if ok else error,
    }


async def _wait_for_tor(max_wait_seconds: float = 90.0) -> bool:
    deadline = time.time() + max_wait_seconds
    while time.time() < deadline:
        ready = await asyncio.to_thread(_check_port, TOR_SOCKS_HOST, TOR_SOCKS_PORT, 0.6)
        with _STATE_LOCK:
            _STATE["tor_ready"] = ready
            _STATE["transport"] = (
                "tor-socks5-remote-dns-3hop"
                if ready and _STATE["onion_enabled"]
                else ("disabled" if not _STATE["onion_enabled"] else "direct-hardened-fallback")
            )
        if ready:
            return True
        await asyncio.sleep(2.0)
    return False


async def _rotation_loop() -> None:
    global _ROTATE_EVENT
    _ROTATE_EVENT = asyncio.Event()
    ready = await _wait_for_tor()
    if ready:
        await rotate_now("bootstrap")
    while _RUNNING:
        timeout = float(_STATE["auto_rotate_seconds"])
        try:
            await asyncio.wait_for(_ROTATE_EVENT.wait(), timeout=timeout)
            _ROTATE_EVENT.clear()
            reason = "event"
        except asyncio.TimeoutError:
            reason = "auto"
        except asyncio.CancelledError:
            break
        except Exception:
            reason = "auto"
        try:
            with _STATE_LOCK:
                enabled = bool(_STATE["onion_enabled"])
            if not enabled:
                continue
            ready = await asyncio.to_thread(
                _check_port, TOR_SOCKS_HOST, TOR_SOCKS_PORT, 0.6
            )
            with _STATE_LOCK:
                _STATE["tor_ready"] = ready
                _STATE["transport"] = (
                    "tor-socks5-remote-dns-3hop" if ready else "direct-hardened-fallback"
                )
            if ready:
                await rotate_now(reason)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            with _STATE_LOCK:
                _STATE["last_error"] = f"rotation-loop: {type(exc).__name__}"
            await asyncio.sleep(2.0)


def start_onion_background_loop() -> None:
    """Called once from FastAPI startup; never blocks /api/health."""
    global _RUNNING, _LOOP_TASK
    _RUNNING = True
    if _LOOP_TASK is not None and not _LOOP_TASK.done():
        return
    try:
        _LOOP_TASK = asyncio.create_task(_rotation_loop())
    except Exception as exc:
        with _STATE_LOCK:
            _STATE["last_error"] = f"loop-start: {type(exc).__name__}"


def stop_onion_background_loop() -> None:
    global _RUNNING, _LOOP_TASK
    _RUNNING = False
    if _LOOP_TASK is not None:
        try:
            _LOOP_TASK.cancel()
        except Exception:
            pass
        _LOOP_TASK = None


def set_onion_enabled(enabled: bool) -> dict:
    with _STATE_LOCK:
        _STATE["onion_enabled"] = bool(enabled)
        _STATE["auto_mode"] = bool(enabled)
        _STATE["transport"] = (
            ("tor-socks5-remote-dns-3hop" if _STATE["tor_ready"] else "direct-hardened-fallback")
            if enabled
            else "disabled"
        )
    if enabled:
        request_rotation("manual-enable")
    return get_onion_status()


def get_onion_status() -> dict:
    with _STATE_LOCK:
        state = dict(_STATE)
    now = time.time()
    last = float(state.get("last_rotation_ts") or 0.0)
    seconds = int(state.get("auto_rotate_seconds") or AUTO_ROTATE_SECONDS)
    countdown = max(0, int(last + seconds - now)) if last else seconds
    ready = bool(state.get("tor_ready"))
    transport = state.get("transport") or "starting"
    return {
        "engine": ENGINE,
        "auto_mode": bool(state.get("onion_enabled")),
        "onion_enabled": bool(state.get("onion_enabled")),
        "zero_trace_headers": bool(state.get("zero_trace_headers")),
        "zero_trace_confirmed": bool(state.get("zero_trace_headers")),
        "auto_rotate_seconds": seconds,
        "tor_ready": ready,
        "socks_available": bool(state.get("socks_available")),
        "transport": transport,
        "proxy": TOR_PROXY_URL if ready else "",
        "circuit_hops": 3 if ready else 0,
        "dns_leak_protection": "remote-dns-via-socks5-connect",
        "proxy_scheme": "socks5",
        "native_onion_support": True,
        "rotation_count": int(state.get("rotation_count") or 0),
        "rotation_countdown_seconds": countdown,
        "last_rotation_reason": state.get("last_rotation_reason") or "",
        "last_rotation_utc": (
            datetime.fromtimestamp(last, timezone.utc).isoformat() if last else ""
        ),
        "exit_ip": _mask_ip(state.get("exit_ip") or ""),
        "exit_country": state.get("exit_country") or "",
        "exit_verified": bool(state.get("exit_verified")),
        "requests_routed": int(state.get("requests_routed") or 0),
        "auto_rotation_count": int(state.get("auto_rotation_count") or 0),
        "rate_limit_rotations": int(state.get("rate_limit_rotations") or 0),
        "manual_rotations": int(state.get("manual_rotations") or 0),
        "new_target_rotations": int(state.get("new_target_rotations") or 0),
        "tor_loss_count": int(state.get("tor_loss_count") or 0),
        "sms_direct_fallbacks": int(state.get("sms_direct_fallbacks") or 0),
        "last_error": state.get("last_error") or "",
        "started_at": state.get("started_at") or "",
        "updated_at": _now_iso(),
    }


def onion_health_snapshot() -> dict:
    """Compact non-sensitive snapshot for /api/health."""
    status = get_onion_status()
    return {
        "auto_mode": status["auto_mode"],
        "transport": status["transport"],
        "tor_ready": status["tor_ready"],
        "zero_trace_headers": status["zero_trace_headers"],
        "rotation_seconds": status["auto_rotate_seconds"],
        "circuit_hops": status["circuit_hops"],
    }
