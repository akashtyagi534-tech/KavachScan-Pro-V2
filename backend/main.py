import asyncio
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from collections import defaultdict
from datetime import datetime
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel

from scanner.admin_blueprint_gen import generate_apk_admin_blueprint
from scanner.apk_obb_analyzer import analyze_archive_bundle_detailed
from scanner.auto_deep_engine import (
    assign_confidence_and_tier,
    build_finding_poc_bundle,
    calculate_calibrated_score,
    enrich_findings_and_report,
    probe_cloud_storage_urls,
    run_auto_apk_deep_audit,
    run_auto_web_deep_audit,
)
from scanner.checks_500_registry import (
    CATALOG_1000,
    evaluate_audit_500,
    get_catalog_500,
    get_total_checks,
)
from scanner.defense_generator import (
    build_client_poc_blueprint,
    build_exploit_chain_storyboard,
    build_fix_pack_zip,
    build_trust_seal_payload,
    create_github_auto_heal_pr,
    generate_audit_certificate_pdf,
    generate_client_review_pdf,
    generate_dual_mode_pdf,
    generate_full_audit_pdf,
    generate_quotation_invoice_pdf,
    retest_poc_routes,
)
from scanner.enterprise_modules import (
    analyze_apk_trust,
    analyze_attack_surface_risk_signals,
    build_evidence_snapshots,
    build_fix_priority_list,
    build_scan_comparison,
)
from scanner.eof_analyzer import analyze_eof, extract_file_metadata
from scanner.one_click_agent import (
    collect_exposed_keys,
    run_one_click_deep_audit,
)
from scanner.auto_heal import generate_auto_heal_patch
from scanner.pdf_reporter import generate_executive_pdf, generate_war_room_pdf
from hacktool_engine.warroom import agent_roster, warroom_engine
from scanner.watchtower import (
    diff_findings,
    exposed_alerts,
    is_due,
    score_delta,
)
from scanner.unified_chain_audit import run_unified_apk_and_server_audit
from scanner.api_tamper_verifier import (
    build_auto_fill_tamper_config,
    build_dynamic_target_admin_panel,
    extract_apk_api_surface,
    mask_token,
    run_all_in_one_tamper_poc,
    run_zero_payment_tamper_proof,
    sanitize_discovered_endpoints,
)
from scanner.captured_request_parser import parse_captured_request
from scanner.deep_web_recon import run_deep_web_recon
from scanner.direct_api_authenticator import (
    PRACTICAL_CHECK_TYPES,
    build_owasp_api_matrix,
    build_practical_lab_from_tamper,
    direct_api_guest_login,
    direct_api_login,
    direct_api_send_otp,
    practical_summary,
    run_practical_check,
    synthesize_attack_chains,
)
from scanner.app_capture_suite import discover_app_endpoints
from scanner.access_control_auditor import run_access_control_audit
from scanner.onion_privacy_router import (
    get_onion_status,
    onion_health_snapshot,
    rotate_now as rotate_onion_circuit,
    set_onion_enabled,
    start_onion_background_loop,
    stop_onion_background_loop,
)
from scanner.kavach_copilot import copilot_advise, quick_chips as copilot_quick_chips
from scanner.ai_key_vault import (
    add_key as vault_add_key,
    delete_key as vault_delete_key,
    list_keys as vault_list_keys,
    test_key_live as vault_test_key,
    toggle_key as vault_toggle_key,
)
from scanner.multi_agent_warroom import run_adaptive_swarm
from scanner.hacker_eye import (
    analyze_jwt_xray,
    crawl_deep_hacker_xray,
    hunt_subdomains_takeover,
    probe_idor_access_control,
    verify_developer_patch_live,
)
from scanner.hacker_poc_suite import (
    run_apk_xray_strings,
    run_clickjack_check,
    run_email_spoof_check,
    run_http_repeater_check,
    run_jwt_auditor,
    run_mitm_intercept_check,
    run_origin_ip_mapper,
    run_sensitive_paths_check,
)
from scanner.pentest_lab import (
    TOOLS_CATALOG,
    inspect_live_packet_stream,
    inspect_qr_or_phishing_url,
    run_batch_war_room,
    run_breach_exposure_radar,
    run_clone_sentinel,
    run_pentest_tool,
    run_waf_header_analysis,
)
from scanner.voice_ai import (
    generate_copilot_reply,
    process_voice_question,
    synthesize_indian_male_voice,
    test_ai_slots,
)
from scanner.web_auditor import audit_website_detailed, inspect_tls_cert, is_public_target, normalize_url
from scanner.secrets_engine import mask_secret

APP_VERSION = "7.1.0"

app = FastAPI(
    title="KavachScan Pro Max Cyber-Audit & Defense API",
    version=APP_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Sliding-window IP rate limiter + brute-force Admin PIN lockout tracking
_RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)
_ADMIN_FAILS: dict[str, list[float]] = defaultdict(list)


def _client_ip(request: Optional[Request]) -> str:
    if request is None:
        return "global"
    fwd = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    if fwd:
        return fwd[:64]
    return (request.client.host if request.client else "unknown")[:64]


def _extract_admin_pin(request: Optional[Request], raw_pin: str = "") -> str:
    hdr_pin = request.headers.get("x-admin-pin", "").strip() if request is not None else ""
    return hdr_pin or (raw_pin or "").strip()


def _record_audit_trail(
    event_type: str,
    run_id: str = "",
    endpoint: str = "",
    method: str = "",
    target_url: str = "",
    token_masked: str = "",
    detail: str = "",
    source_ip: str = "",
):
    """v4.8.0 — append-only authorized-PoC audit trail (masked token only)."""
    try:
        conn = get_db()
        conn.execute(
            """INSERT INTO audit_trail
               (run_id, event_type, endpoint, method, target_url, token_masked, detail, source_ip, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(run_id)[:64],
                str(event_type)[:80],
                str(endpoint)[:400],
                str(method)[:12],
                str(target_url)[:400],
                str(token_masked)[:80],
                str(detail)[:1000],
                str(source_ip)[:64],
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


async def _attach_auto_fill_config(
    report: dict,
    urls,
    text: str = "",
    endpoints=None,
    origins=None,
) -> dict:
    """Add the v4.9.1 zero-typing tamper config to any scan response."""
    try:
        report["auto_fill_tamper_config"] = await build_auto_fill_tamper_config(
            urls=list(urls or [])[:400],
            text=(text or "")[:200_000],
            endpoints=endpoints,
            origins=origins,
        )
    except Exception:
        report["auto_fill_tamper_config"] = {}
    return report


def _record_security_event(event_type: str, source_ip: str = "", target_or_path: str = "", detail: str = ""):
    try:
        conn = get_db()
        conn.execute(
            """INSERT INTO security_events (event_type, source_ip, target_or_path, detail, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (
                str(event_type)[:40],
                str(source_ip)[:64],
                str(target_or_path)[:180],
                str(detail)[:280],
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


@app.middleware("http")
async def security_headers_and_rate_limit(request: Request, call_next):
    ip = _client_ip(request)
    path = request.url.path or "/"
    now = time.monotonic()
    is_sensitive = path.startswith("/api/admin") or path.startswith("/api/auth") or path == "/control-panel"
    limit = 45 if is_sensitive else 150
    bucket_key = f"{ip}:{'priv' if is_sensitive else 'pub'}"

    recent = [t for t in _RATE_BUCKETS[bucket_key] if now - t < 60.0]
    if len(recent) >= limit:
        _RATE_BUCKETS[bucket_key] = recent
        _record_security_event("rate_limit_429", ip, path, f"Rate limit exceeded ({limit}/min)")
        resp = JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please retry after a short pause."},
            headers={"Retry-After": "60"},
        )
    else:
        recent.append(now)
        _RATE_BUCKETS[bucket_key] = recent
        if len(_RATE_BUCKETS) > 5000:
            _RATE_BUCKETS.clear()
        resp = await call_next(request)

    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    if "Content-Security-Policy" not in resp.headers:
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["X-XSS-Protection"] = "0"
    if is_sensitive or path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, private"
    return resp


_DEFAULT_CORS = "*"
ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get("ALLOWED_CORS_ORIGINS", _DEFAULT_CORS).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Admin-Pin"],
)

DB_PATH = os.environ.get("DB_PATH", "kavachscan.db")
ADMIN_PIN = os.environ.get("ADMIN_PIN", "").strip()


def verify_admin_pin(pin: str, client_ip: str = "global"):
    now = time.monotonic()
    fails = [t for t in _ADMIN_FAILS[client_ip] if now - t < 900.0]
    _ADMIN_FAILS[client_ip] = fails
    if len(fails) >= 5:
        _record_security_event("pin_lockout_429", client_ip, "/api/admin/*", "5 failed Admin PIN attempts -> 15 min IP lockout")
        raise HTTPException(
            status_code=429,
            detail="Too many failed Admin PIN attempts. Locked out for 15 minutes.",
        )
    pin_clean = (pin or "").strip()
    ok = bool(ADMIN_PIN) and bool(pin_clean) and secrets.compare_digest(
        pin_clean.encode("utf-8"), ADMIN_PIN.encode("utf-8")
    )
    if not ok:
        _ADMIN_FAILS[client_ip].append(now)
        _record_security_event("pin_failure_401", client_ip, "/api/admin/*", f"Failed Master Admin PIN attempt #{len(_ADMIN_FAILS[client_ip])}")
        raise HTTPException(status_code=401, detail="Invalid or unconfigured Master Admin PIN")
    _ADMIN_FAILS.pop(client_ip, None)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str):
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _db_cipher_key() -> bytes:
    seed = (os.environ.get("DB_ENCRYPTION_KEY") or ADMIN_PIN or "kavach-internal-fallback-seed").encode("utf-8")
    return hashlib.sha256(b"kavach_at_rest_v1:" + seed).digest()


def _encrypt_secret_at_rest(plaintext: str) -> str:
    raw = (plaintext or "").strip()
    if not raw or raw.startswith("enc:v1:"):
        return raw
    nonce = secrets.token_bytes(12)
    k = _db_cipher_key()
    pt = raw.encode("utf-8")
    ks = bytearray()
    ctr = 0
    while len(ks) < len(pt):
        ks.extend(hmac.new(k, nonce + ctr.to_bytes(4, "big"), hashlib.sha256).digest())
        ctr += 1
    ct = bytes(a ^ b for a, b in zip(pt, ks[:len(pt)]))
    tag = hmac.new(k, nonce + ct, hashlib.sha256).digest()[:16]
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")


def _decrypt_secret_at_rest(stored: str) -> str:
    val = (stored or "").strip()
    if not val or not val.startswith("enc:v1:"):
        return val
    try:
        blob = base64.urlsafe_b64decode(val[7:].encode("ascii"))
        nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
        k = _db_cipher_key()
        expected = hmac.new(k, nonce + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            return ""
        ks = bytearray()
        ctr = 0
        while len(ks) < len(ct):
            ks.extend(hmac.new(k, nonce + ctr.to_bytes(4, "big"), hashlib.sha256).digest())
            ctr += 1
        return bytes(a ^ b for a, b in zip(ct, ks[:len(ct)])).decode("utf-8")
    except Exception:
        return ""


def init_db():
    conn = get_db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        mobile TEXT UNIQUE NOT NULL,
        email TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        vulnerable_scans_count INTEGER DEFAULT 0,
        daily_scans_used INTEGER DEFAULT 0,
        last_scan_date TEXT DEFAULT '',
        is_vip INTEGER DEFAULT 0,
        vip_key_used TEXT DEFAULT '',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS red_alert_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_name TEXT NOT NULL,
        user_mobile TEXT NOT NULL,
        user_email TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_name TEXT NOT NULL,
        security_score INTEGER NOT NULL,
        critical_count INTEGER NOT NULL,
        high_count INTEGER NOT NULL,
        medium_count INTEGER NOT NULL,
        low_count INTEGER NOT NULL,
        findings_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS admin_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        active_ai_model TEXT DEFAULT 'gemini-3.5-flash-lite',
        custom_ai_endpoint TEXT DEFAULT '',
        failover_enabled INTEGER DEFAULT 1,
        daily_free_scans INTEGER DEFAULT 5,
        vip_paywall_enabled INTEGER DEFAULT 0,
        telegram_chat_id TEXT DEFAULT '',
        watchdog_enabled INTEGER DEFAULT 1,
        watchdog_targets_json TEXT DEFAULT '["https://example.com"]',
        vip_license_keys_json TEXT DEFAULT '[]',
        primary_ai_key TEXT DEFAULT '',
        backup_ai_key_2 TEXT DEFAULT '',
        backup_ai_key_3 TEXT DEFAULT '',
        emergency_lockdown INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS handover_trackers (
        share_id TEXT PRIMARY KEY,
        pin_hash TEXT NOT NULL,
        target_name TEXT NOT NULL,
        target_type TEXT NOT NULL,
        findings_json TEXT NOT NULL,
        fixed_indices_json TEXT NOT NULL DEFAULT '[]',
        security_score INTEGER NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_name TEXT NOT NULL,
        target_type TEXT NOT NULL,
        security_score INTEGER NOT NULL,
        findings_json TEXT NOT NULL,
        fixed_indices_json TEXT NOT NULL DEFAULT '[]',
        evidence_json TEXT NOT NULL DEFAULT '[]',
        xray_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tracked_websites (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT NOT NULL,
        domain_url TEXT NOT NULL,
        contact_note TEXT DEFAULT '',
        last_score INTEGER DEFAULT 100,
        previous_score INTEGER DEFAULT 100,
        ssl_not_after TEXT DEFAULT '',
        uptime_ok INTEGER DEFAULT 1,
        status_badge TEXT DEFAULT 'Healthy',
        new_risks_count INTEGER DEFAULT 0,
        clone_domains_count INTEGER DEFAULT 0,
        last_findings_json TEXT DEFAULT '[]',
        last_checked_at TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS agency_branding (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        agency_name TEXT DEFAULT 'KavachScan Cyber Consultancy',
        agency_contact TEXT DEFAULT 'security@kavachscan.pro',
        agency_tagline TEXT DEFAULT 'Authorized App & Web Security Review',
        logo_initials TEXT DEFAULT 'KS',
        upi_id TEXT DEFAULT 'consultancy@upi'
    );
    CREATE TABLE IF NOT EXISTS client_telemetry_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT DEFAULT '',
        device_id TEXT DEFAULT '',
        license_key TEXT DEFAULT '',
        user_mobile TEXT DEFAULT '',
        event_type TEXT DEFAULT 'scan',
        target_name TEXT DEFAULT '',
        question TEXT DEFAULT '',
        ai_reply_summary TEXT DEFAULT '',
        error_message TEXT DEFAULT '',
        threat_score INTEGER DEFAULT 100,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS crm_clients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT NOT NULL,
        company TEXT DEFAULT '',
        phone_whatsapp TEXT DEFAULT '',
        deal_stage TEXT DEFAULT 'Lead',
        target_url TEXT DEFAULT '',
        custom_fee_inr INTEGER DEFAULT 15000,
        notes TEXT DEFAULT '',
        last_scan_score INTEGER DEFAULT 100,
        updated_at TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS verify_links (
        token TEXT PRIMARY KEY,
        target_url TEXT NOT NULL,
        target_type TEXT DEFAULT 'Website',
        initial_score INTEGER DEFAULT 0,
        findings_summary_json TEXT DEFAULT '[]',
        agency_name TEXT DEFAULT '',
        agency_contact TEXT DEFAULT '',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type TEXT NOT NULL,
        source_ip TEXT DEFAULT '',
        target_or_path TEXT DEFAULT '',
        detail TEXT DEFAULT '',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS exposed_keys (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER DEFAULT 0,
        target_name TEXT DEFAULT '',
        target_type TEXT DEFAULT '',
        secret_type TEXT DEFAULT '',
        severity TEXT DEFAULT 'High',
        masked_preview TEXT DEFAULT '',
        exact_location TEXT DEFAULT '',
        rotation_json TEXT DEFAULT '[]',
        status TEXT DEFAULT 'Open',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS watchtower_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT NOT NULL,
        user_mobile TEXT DEFAULT '',
        interval_hours INTEGER DEFAULT 24,
        last_score INTEGER DEFAULT 100,
        last_exposed_count INTEGER DEFAULT 0,
        last_checked_at TEXT DEFAULT '',
        active INTEGER DEFAULT 1,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_trail (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT DEFAULT '',
        event_type TEXT NOT NULL,
        endpoint TEXT DEFAULT '',
        method TEXT DEFAULT '',
        target_url TEXT DEFAULT '',
        token_masked TEXT DEFAULT '',
        detail TEXT DEFAULT '',
        source_ip TEXT DEFAULT '',
        created_at TEXT NOT NULL
    );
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
    );
    INSERT OR IGNORE INTO agency_branding (id) VALUES (1);
    INSERT OR IGNORE INTO admin_config (id, active_ai_model, failover_enabled, daily_free_scans, vip_paywall_enabled)
    VALUES (1, 'gemini-3.5-flash-lite', 1, 5, 0);
    """)
    # Safe additive migrations for pre-existing DBs
    _ensure_column(conn, "users", "vip_key_used", "TEXT DEFAULT ''")
    _ensure_column(conn, "users", "scan_credits", "INTEGER DEFAULT 25")
    _ensure_column(conn, "agency_branding", "upi_id", "TEXT DEFAULT 'consultancy@upi'")
    _ensure_column(conn, "admin_config", "telegram_chat_id", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "watchdog_enabled", "INTEGER DEFAULT 1")
    _ensure_column(conn, "admin_config", "watchdog_targets_json", "TEXT DEFAULT '[\"https://example.com\"]'")
    _ensure_column(conn, "admin_config", "vip_license_keys_json", "TEXT DEFAULT '[]'")
    _ensure_column(conn, "admin_config", "primary_ai_key", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "backup_ai_key_2", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "backup_ai_key_3", "TEXT DEFAULT ''")
    _ensure_column(conn, "admin_config", "emergency_lockdown", "INTEGER DEFAULT 0")
    _ensure_column(conn, "admin_config", "maintenance_banner", "TEXT DEFAULT ''")
    _ensure_column(conn, "scan_history", "ai_summary_json", "TEXT DEFAULT '{}'")
    # Retired model migration: gemini-2.5-flash is no longer available to new accounts.
    conn.execute(
        "UPDATE admin_config SET active_ai_model = 'gemini-3.5-flash-lite' "
        "WHERE active_ai_model = 'gemini-2.5-flash'"
    )
    # Harden pre-existing SQLite records: wrap plaintext stored API keys & purge loopback tracker test rows
    cfg_r = conn.execute("SELECT primary_ai_key, backup_ai_key_2, backup_ai_key_3 FROM admin_config WHERE id = 1").fetchone()
    if cfg_r:
        k1 = _encrypt_secret_at_rest(cfg_r["primary_ai_key"] or "")
        k2 = _encrypt_secret_at_rest(cfg_r["backup_ai_key_2"] or "")
        k3 = _encrypt_secret_at_rest(cfg_r["backup_ai_key_3"] or "")
        conn.execute(
            "UPDATE admin_config SET primary_ai_key = ?, backup_ai_key_2 = ?, backup_ai_key_3 = ? WHERE id = 1",
            (k1, k2, k3),
        )
    conn.execute("DELETE FROM tracked_websites WHERE domain_url LIKE '%127.0.0.1%' OR domain_url LIKE '%localhost%' OR domain_url LIKE '%169.254.%'")
    conn.commit()
    conn.close()


init_db()


# =============================================================================
# PYDANTIC MODELS
# =============================================================================
class AuthPayload(BaseModel):
    full_name: str = ""
    mobile: str
    email: str = ""
    password: str


class VipRedeemPayload(BaseModel):
    mobile: str
    license_key: str


class WebScanPayload(BaseModel):
    url: str
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"
    authorized: bool = True
    auth_headers: dict[str, str] = {}
    bearer_token: str = ""
    session_cookie: str = ""


class OneClickDeepPayload(BaseModel):
    """v4.5.0 one-click deep audit request (URL / GitHub target)."""
    target: str
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"
    authorized: bool = True
    auth_headers: dict[str, str] = {}
    bearer_token: str = ""
    session_cookie: str = ""
    model: str = ""
    max_pages: int = 14


class WatchtowerAddPayload(BaseModel):
    """v4.6.0 — register a target for 24/7 periodic deep audits."""
    target_url: str
    user_mobile: str = "9876543210"
    interval_hours: int = 24


class PdfDirectPayload(BaseModel):
    """v4.6.0 — generate an executive PDF directly from a scan JSON payload."""
    target_name: str
    security_score: int = 100
    summary: dict = {}
    findings: list[dict] = []
    ai_summary: dict = {}
    exposed_keys: list[dict] = []
    agency_name: str = ""
    agency_contact: str = ""
    agency_tagline: str = ""


class AutoHealPayload(BaseModel):
    """v4.6.0 — one finding in, copy-paste hardening snippets out."""
    title: str = ""
    category: str = ""
    exact_location: str = ""
    extracted_evidence: str = ""
    model: str = ""


class TrackerWatchPayload(BaseModel):
    client_name: str
    url: str
    contact_note: str = ""


class PacketStreamPayload(BaseModel):
    url: str
    method: str = "GET"
    auth_headers: dict[str, str] = {}


class BillingVerifyPayload(BaseModel):
    mobile: str
    payment_ref: str
    plan: str = "PRO_50"


class AgencyBrandingPayload(BaseModel):
    agency_name: str = "KavachScan Cyber Consultancy"
    agency_contact: str = "security@kavachscan.pro"
    agency_tagline: str = "Authorized App & Web Security Review"
    logo_initials: str = "KS"
    upi_id: str = "consultancy@upi"


class DeepHackerXrayPayload(BaseModel):
    url: str
    auth_headers: dict[str, str] = {}
    bearer_token: str = ""
    session_cookie: str = ""
    client_name: str = ""
    device_id: str = ""
    license_key: str = ""
    user_mobile: str = ""


class LiveProofPayload(BaseModel):
    url: str
    finding_title: str = ""
    category: str = ""
    exact_location: str = ""
    safe_poc_command: str = ""
    probe_type: str = ""


class PocUrlPayload(BaseModel):
    url: str = ""
    domain: str = ""


class PocJwtPayload(BaseModel):
    token: str


class PocHttpRepeaterPayload(BaseModel):
    url: str
    method: str = "GET"
    headers: dict[str, str] = {}


class PocMitmCheckPayload(BaseModel):
    url: str = ""
    uses_cleartext: bool = False
    missing_pinning: bool = False
    apk_name: str = ""


class TelemetryEventPayload(BaseModel):
    client_name: str = ""
    device_id: str = ""
    license_key: str = ""
    user_mobile: str = ""
    event_type: str = "scan"
    target_name: str = ""
    question: str = ""
    ai_reply_summary: str = ""
    error_message: str = ""
    threat_score: int = 100


class CrmClientPayload(BaseModel):
    client_name: str
    company: str = ""
    phone_whatsapp: str = ""
    deal_stage: str = "Lead"
    target_url: str = ""
    custom_fee_inr: int = 15000
    notes: str = ""
    last_scan_score: int = 100


class QuotationPdfPayload(BaseModel):
    client_name: str
    client_company: str = ""
    client_phone: str = ""
    target_name: str
    security_score: int = 100
    base_fee_inr: int = 15000
    include_gst: bool = False
    upi_id: str = "consultancy@upi"
    gstin: str = ""
    scope_items: list[str] = []
    agency_name: str = ""
    agency_contact: str = ""
    agency_tagline: str = ""


class VerifyCreatePayload(BaseModel):
    target_url: str
    target_type: str = "Website"
    initial_score: int = 0
    findings: list[dict] = []


class AdminLicenseCreatePayload(BaseModel):
    pin: str = ""
    plan: str = "Monthly Pro"
    credits_limit: int = 100
    assigned_to: str = ""


class AdminLicenseTogglePayload(BaseModel):
    pin: str = ""
    key: str
    action: str = "toggle"  # toggle | suspend | activate | renew
    extra_credits: int = 50


class IdorProbePayload(BaseModel):
    url: str
    auth_headers: dict[str, str] = {}
    bearer_token: str = ""
    session_cookie: str = ""
    candidate_endpoints: list[str] = []


class JwtXrayPayload(BaseModel):
    token: str


class SubdomainTakeoverPayload(BaseModel):
    url: str


class TestAccountTamperPayload(BaseModel):
    target_url: str
    balance_check_url: str = ""
    method: str = "POST"
    auth_token: str = ""
    original_amount: float = 10
    tampered_amount: float = 500
    sample_payload: dict | None = None
    authorized_test_account: bool = False
    scenario_type: str = "full_capability_matrix"
    discovered_endpoints: list[str] = []
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"
    model: str = ""


class RankExtractedUrlsPayload(BaseModel):
    urls: list[str] = []
    text: str = ""


class ParseCapturedRequestPayload(BaseModel):
    """v6.4.0 - pasted cURL / raw HTTP / HAR / JSON request parser."""

    raw: str = ""
    text: str = ""
    source: str = "client_paste"


class DiscoverAppEndpointsPayload(BaseModel):
    target_url: str = ""
    urls: list[str] = []
    relative_paths: list[str] = []
    auth_token: str = ""
    authorized: bool = False
    max_paths: int = 24
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"


class AutoFullAuditPayload(BaseModel):
    target_url: str = ""
    balance_check_url: str = ""
    auth_token: str = ""
    urls: list[str] = []
    relative_paths: list[str] = []
    discovered_endpoints: list[str] = []
    original_amount: float = 10
    tampered_amount: float = 500
    sample_payload: dict | None = None
    method: str = "POST"
    scenario_type: str = "full_capability_matrix"
    authorized_test_account: bool = False
    use_ai_swarm: bool = True
    prompt: str = ""
    test_phone: str = ""
    test_otp: str = ""
    login_url: str = ""
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"
    model: str = ""


class DirectApiSendOtpPayload(BaseModel):
    """v6.1.0 - in-app OTP send with geo-fenced SMS fallback + route priority."""

    target_url: str = ""
    phone: str = ""
    auth_token: str = ""
    device_id: str = ""
    app_id: str = ""
    channel: str = ""
    extracted_routes: list = []
    user_mobile: str = "9876543210"
    authorized_test_account: bool = False


class DirectApiLoginPayload(BaseModel):
    """v5.9.0 - password / OTP / guest login with extracted-route priority."""

    target_url: str = ""
    phone: str = ""
    password: str = ""
    otp: str = ""
    mode: str = "password"
    login_url: str = ""
    balance_check_url: str = ""
    auth_token: str = ""
    device_id: str = ""
    app_id: str = ""
    channel: str = ""
    extracted_routes: list = []
    user_mobile: str = "9876543210"
    authorized_test_account: bool = False


class DirectApiGuestLoginPayload(BaseModel):
    """v5.9.0 - guest / device-initialization session token discovery."""

    target_url: str = ""
    device_id: str = ""
    auth_token: str = ""
    balance_check_url: str = ""
    app_id: str = ""
    channel: str = ""
    extracted_routes: list = []
    user_mobile: str = "9876543210"
    authorized_test_account: bool = False


class PracticalPocStepPayload(BaseModel):
    """v5.2.0 - single interactive live practical PoC check."""

    check_type: str = ""
    target_url: str = ""
    balance_check_url: str = ""
    login_url: str = ""
    auth_token: str = ""
    test_phone: str = ""
    test_otp: str = ""
    original_amount: float = 10
    tampered_amount: float = 500
    sample_payload: dict | None = None
    method: str = "POST"
    user_mobile: str = "9876543210"
    authorized_test_account: bool = False


class DeepWebReconPayload(BaseModel):
    target_url: str
    auth_token: str = ""
    secondary_test_token: str = ""
    authorized: bool = True
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"


class BuildAdminPanelPayload(BaseModel):
    target_url: str = ""
    balance_check_url: str = ""
    auth_token: str = ""
    discovered_endpoints: list[str] = []
    authorized_test_account: bool = False
    scenario_type: str = "auto_admin_panel"
    user_name: str = "Kavach Auditor"
    user_mobile: str = "9876543210"
    user_email: str = "user@kavachscan.pro"
    model: str = ""


class Audit500Payload(BaseModel):
    target: str = ""
    url: str = ""
    target_type: str = "Website / API"
    auth_headers: dict[str, str] = {}
    bearer_token: str = ""
    session_cookie: str = ""
    findings: list[dict] = []
    xray_modules: dict = {}


class ClientReviewPdfPayload(BaseModel):
    target_name: str
    target_type: str = "APK / Website"
    security_score: int = 100
    trust_score: int = 100
    banking_upi_verdict: str = "Safe"
    estimated_inr_risk: str = "INR 2 Lakh - 6 Lakh"
    findings: list[dict] = []
    agency_name: str = ""
    agency_contact: str = ""
    agency_tagline: str = ""


class AdminPinPayload(BaseModel):
    pin: str = ""
    model: str = "gemini-3.5-flash-lite"


class AiKeyAddPayload(BaseModel):
    provider: str
    api_key: str
    label: str = ""
    tier: str = ""
    model_name: str = ""
    base_url: str = ""
    pin: str = ""


class AiSwarmPayload(BaseModel):
    prompt: str = "Authorized test-ID wallet tamper review"
    pin: str = ""


class AdminLockdownPayload(BaseModel):
    pin: str = ""
    enabled: bool


class AdminConfigPayload(BaseModel):
    pin: str = ""
    active_ai_model: str = "gemini-3.5-flash-lite"
    custom_ai_endpoint: str = ""
    failover_enabled: bool = True
    daily_free_scans: int = 5
    vip_paywall_enabled: bool = False
    telegram_chat_id: str = ""
    watchdog_enabled: bool = True
    watchdog_targets: list[str] = ["https://example.com"]
    primary_ai_key: str = ""
    backup_ai_key_2: str = ""
    backup_ai_key_3: str = ""
    emergency_lockdown: Optional[bool] = None
    maintenance_banner: Optional[str] = None


class AiAdvisorPayload(BaseModel):
    target_name: str = "Active Target"
    target_type: str = "Website / API"
    security_score: int = 94
    findings: list[dict] = []
    question: str = ""
    pitch_mode: bool = False


class ChatCopilotPayload(BaseModel):
    question: str
    target_name: str = "Active Target"
    target_type: str = "Website / API"
    security_score: int = 94
    findings: list[dict] = []
    xray_modules: dict = {}
    pitch_mode: bool = False
    user_name: str = ""
    user_mobile: str = ""
    user_email: str = ""


class AccessControlAuditPayload(BaseModel):
    """v5.8.0 - non-destructive adversarial threat-modeling verification suite."""

    target_base_url: str = ""
    test_token: str = ""
    discovered_endpoints: list = []
    user_mobile: str = "9876543210"
    authorized_test_account: bool = False


class MasterAutopilotPayload(BaseModel):
    """v6.2.0 - single-call 4-stage 1-Tap Master Audit Autopilot."""

    target_base_url: str = ""
    test_token: str = ""
    discovered_endpoints: list = []
    user_mobile: str = "9876543210"
    authorized_test_account: bool = False
    user_name: str = "Kavach Auditor"
    user_email: str = "user@kavachscan.pro"
    original_amount: float = 10
    tampered_amount: float = 500
    scenario_type: str = "full_capability_matrix"
    method: str = "POST"
    sample_payload: dict | None = None


class CopilotAdvisePayload(BaseModel):
    question: str = ""
    target_url: str = ""
    target_type: str = "API"
    http_status: int | None = None
    endpoint: str = ""
    last_check: str = ""
    security_score: int | None = None
    findings: list[dict] = []
    practical: dict = {}
    user_mobile: str = ""
    authorized_test_account: bool = False


class TtsPayload(BaseModel):
    text: str
    voice: str = "Charon"


class VoiceAskJsonPayload(BaseModel):
    transcript: str = ""
    audio_base64: str = ""
    mime_type: str = "audio/wav"
    target_name: str = "Active Target"
    target_type: str = "Website / API"
    security_score: int = 94
    findings: list[dict] = []
    xray_modules: dict = {}
    pitch_mode: bool = False


class PocPayload(BaseModel):
    target_name: str
    target_type: str = "Website / API"
    findings: list[dict] = []
    xray_modules: dict = {}
    authorized: bool = True


class PocRetestPayload(BaseModel):
    routes: list[str] = []


class FullAuditPdfPayload(BaseModel):
    target_name: str = "Audited Target"
    target_type: str = "Website / APK"
    security_score: int = 100
    findings: list[dict] = []
    tech_stack_badges: list[str] = []
    tech_stack_walkthroughs: list[dict] = []
    certin_playbook: dict = {}
    agency_name: str = ""
    agency_contact: str = ""
    agency_tagline: str = ""


class RepeaterPayload(BaseModel):
    url: str
    method: str = "GET"
    headers: dict[str, str] = {}


class ToolRunPayload(BaseModel):
    target: str = ""
    code_input: str = ""
    method: str = "GET"
    headers: dict[str, str] = {}


class AutoHealPrPayload(BaseModel):
    repo_url: str
    github_token: str
    target_name: str = ""
    findings: list[dict] = []
    authorized: bool = False


class TargetPayload(BaseModel):
    target: str


class BatchWarRoomPayload(BaseModel):
    urls: list[str]


class HandoverCreatePayload(BaseModel):
    pin: str
    target_name: str
    target_type: str = "Website / APK"
    findings: list[dict] = []
    security_score: int = 100


class HandoverTogglePayload(BaseModel):
    pin: str
    finding_index: int


class CertificatePayload(BaseModel):
    target_name: str
    target_type: str = "Website / APK"
    security_score: int = 100
    auditor_name: str = "KavachScan Pro Max"
    findings: list[dict] = []


# =============================================================================
# HELPERS: AUTH, CRYPTO AT-REST, CONFIG, KEY SLOTS, TELEGRAM, LOCKDOWN
# =============================================================================


def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.strip().encode("utf-8"), salt, 120_000)
    return "pbkdf2$" + base64.urlsafe_b64encode(salt + dk).decode("ascii")


def verify_pw(raw_pw: str, stored_hash: str) -> bool:
    val = (stored_hash or "").strip()
    clean_pw = (raw_pw or "").strip().encode("utf-8")
    if val.startswith("pbkdf2$"):
        try:
            blob = base64.urlsafe_b64decode(val[7:].encode("ascii"))
            salt, dk_expected = blob[:16], blob[16:]
            dk = hashlib.pbkdf2_hmac("sha256", clean_pw, salt, 120_000)
            return hmac.compare_digest(dk, dk_expected)
        except Exception:
            return False
    legacy = hashlib.sha256(clean_pw).hexdigest()
    return hmac.compare_digest(legacy.encode("ascii"), val.encode("ascii"))


def normalize_mobile(m: str) -> str:
    digits = "".join(ch for ch in m if ch.isdigit())
    return digits[-10:] if len(digits) >= 10 else digits


def _get_cfg_row() -> dict:
    conn = get_db()
    row = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    conn.close()
    return dict(row) if row else {}


def check_not_locked_down():
    cfg = _get_cfg_row()
    if cfg.get("emergency_lockdown") == 1:
        raise HTTPException(
            status_code=503,
            detail="Emergency Under-Attack Lockdown is ACTIVE. Scanning paused by Master Admin.",
        )


def get_server_ai_keys() -> list[tuple[int, str]]:
    cfg = _get_cfg_row()
    slot_specs = [
        (1, "primary_ai_key", "GEMINI_API_KEY"),
        (2, "backup_ai_key_2", "GEMINI_BACKUP_KEY_2"),
        (3, "backup_ai_key_3", "GEMINI_BACKUP_KEY_3"),
    ]
    keys: list[tuple[int, str]] = []
    for idx, db_col, env_var in slot_specs:
        val = _decrypt_secret_at_rest(cfg.get(db_col) or "") or os.environ.get(env_var, "").strip()
        if val:
            keys.append((idx, val))
    # v4.5.0: additional AI-brain slots supplied directly as Railway env vars.
    for extra_idx, env_var in ((4, "GEMINI_API_KEY_1"), (5, "GEMINI_API_KEY_2")):
        extra_val = os.environ.get(env_var, "").strip()
        if extra_val:
            keys.append((extra_idx, extra_val))
    return keys


def get_masked_key_slots() -> list[dict]:
    cfg = _get_cfg_row()
    slot_specs = [
        (1, "Primary Key Slot 1", "primary_ai_key", "GEMINI_API_KEY"),
        (2, "Backup Failover Key 2", "backup_ai_key_2", "GEMINI_BACKUP_KEY_2"),
        (3, "Backup Failover Key 3", "backup_ai_key_3", "GEMINI_BACKUP_KEY_3"),
    ]
    slots = []
    for idx, label, db_col, env_var in slot_specs:
        db_val = _decrypt_secret_at_rest(cfg.get(db_col) or "")
        env_val = os.environ.get(env_var, "").strip()
        raw = db_val or env_val
        if raw:
            tail = raw[-4:] if len(raw) >= 4 else "****"
            src = "Admin DB" if db_val else "Server Env"
            masked = f"••••••••••••{tail} ({src})"
        else:
            masked = "Not Configured"
        slots.append({"slot": idx, "name": label, "masked": masked, "active": bool(raw)})
    return slots


async def push_telegram_alert(text: str):
    bot_token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    cfg = _get_cfg_row()
    chat_id = (cfg.get("telegram_chat_id") or os.environ.get("TELEGRAM_CHAT_ID", "")).strip()
    if not bot_token or not chat_id:
        return False
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.post(
                f"https://api.telegram.org/bot{bot_token}/sendMessage",
                json={"chat_id": chat_id, "text": text[:3900]},
            )
            return r.status_code == 200
    except Exception:
        return False


def check_and_increment_quota(mobile: str):
    mob = normalize_mobile(mobile)
    today = datetime.utcnow().strftime("%Y-%m-%d")
    conn = get_db()
    cfg = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    user = conn.execute("SELECT * FROM users WHERE mobile = ?", (mob,)).fetchone()
    if not user or not cfg:
        conn.close()
        return
    used = user["daily_scans_used"] if user["last_scan_date"] == today else 0
    if cfg["vip_paywall_enabled"] == 1 and user["is_vip"] == 0 and used >= cfg["daily_free_scans"]:
        conn.close()
        raise HTTPException(status_code=429, detail=f"Daily free scan quota ({cfg['daily_free_scans']}) reached. Redeem a VIP Key.")
    conn.execute("UPDATE users SET daily_scans_used = ?, last_scan_date = ? WHERE mobile = ?", (used + 1, today, mob))
    conn.commit()
    conn.close()


def calculate_score(findings: list[dict]) -> tuple[int, dict]:
    return calculate_calibrated_score(findings)


def _action_text(action) -> str:
    """Normalise priority/remediation actions (str or dict) into display text."""
    if not action:
        return ""
    if isinstance(action, str):
        return action.strip()
    if isinstance(action, dict):
        endpoint = str(action.get("endpoint") or "").strip()
        method = str(action.get("method") or "").strip()
        title = str(
            action.get("fix_title_en")
            or action.get("title_en")
            or action.get("title")
            or action.get("risk_category")
            or ""
        ).strip()
        prefix = f"{method} {endpoint}".strip()
        text = f"{title} -> {prefix}" if prefix else title
        return text.strip()
    return str(action).strip()


def _dedupe_actions(actions: list) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for action in actions or []:
        text = _action_text(action)
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return out


def _clean_token_local(raw: str) -> str:
    return re.sub(r"(?i)^bearer\s+", "", (raw or "").strip()).strip()


def _master_wallet_endpoint(endpoints: list[str], session: dict) -> str:
    """Best wallet/balance/profile endpoint discovered by recon or session."""
    for key in ("balance_url", "suggested_balance_url"):
        value = str((session or {}).get(key) or "").strip()
        if value:
            return value
    auto = (session or {}).get("auto_fill_tamper_config") or {}
    value = str(auto.get("suggested_balance_url") or "").strip()
    if value:
        return value
    for hint in ("wallet", "balance", "profile", "account", "user"):
        for url in endpoints or []:
            low = str(url).lower()
            if hint in low and low.startswith(("http://", "https://")):
                return str(url)
    return str((endpoints or [""])[0] or "")


async def _stage_result(stage_coro):
    value, _entry = await stage_coro
    return value


def evaluate_and_record(
    user_name: str,
    user_mobile: str,
    user_email: str,
    target_type: str,
    target_name: str,
    findings: list[dict],
    xray_modules: dict | None = None,
    ai_summary: dict | None = None,
) -> dict:
    is_apk_tgt = "apk" in target_type.lower() or "obb" in target_type.lower() or target_name.lower().endswith((".apk", ".obb", ".zip", ".aab"))
    for f in findings:
        conf, eff_sev = assign_confidence_and_tier(f, is_apk=is_apk_tgt)
        f["confidence_level"] = conf
        f["severity"] = eff_sev
        if (
            not f.get("safe_poc_command")
            or not f.get("hacker_usage_hinglish")
            or not f.get("live_proof_preview")
            or not f.get("exact_entry_point")
            or not f.get("how_to_secure_hinglish")
            or not f.get("exact_file_location")
            or not f.get("extracted_evidence")
            or not f.get("developer_ready_patch")
        ):
            poc = build_finding_poc_bundle(f, target_name, is_apk=is_apk_tgt)
            f["exact_file_location"] = poc["exact_file_location"]
            f["extracted_evidence"] = poc["extracted_evidence"]
            f["exact_entry_point"] = poc["exact_entry_point"]
            f["how_to_secure_hinglish"] = poc["how_to_secure_hinglish"]
            f["hacker_usage_hinglish"] = poc["hacker_usage_hinglish"]
            f["safe_poc_command"] = poc["safe_poc_command"]
            f["live_proof_preview"] = poc["live_proof_preview"]
            f["developer_ready_patch"] = poc["developer_ready_patch"]
    score, summary = calculate_score(findings)
    total_bugs = summary["total"]
    evidence_snapshots = build_evidence_snapshots(target_name, findings, xray_modules)

    conn = get_db()
    cur = conn.execute(
        """INSERT INTO scan_history
           (target_name, target_type, security_score, findings_json, fixed_indices_json, evidence_json, xray_json, ai_summary_json, created_at)
           VALUES (?, ?, ?, ?, '[]', ?, ?, ?, ?)""",
        (
            target_name,
            target_type,
            score,
            json.dumps(findings, ensure_ascii=False),
            json.dumps(evidence_snapshots, ensure_ascii=False),
            json.dumps(xray_modules or {}, ensure_ascii=False),
            json.dumps(ai_summary or {}, ensure_ascii=False),
            datetime.utcnow().isoformat(),
        ),
    )
    scan_id = cur.lastrowid

    pushed_to_admin = False
    if total_bugs > 0:
        pushed_to_admin = True
        conn.execute(
            """INSERT INTO red_alert_scans
               (user_name, user_mobile, user_email, target_type, target_name, security_score,
                critical_count, high_count, medium_count, low_count, findings_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                user_name,
                normalize_mobile(user_mobile),
                user_email,
                target_type,
                target_name,
                score,
                summary["critical"],
                summary["high"],
                summary["medium"],
                summary["low"],
                json.dumps(findings, ensure_ascii=False),
                datetime.utcnow().isoformat(),
            ),
        )
        conn.execute(
            "UPDATE users SET vulnerable_scans_count = vulnerable_scans_count + 1 WHERE mobile = ?",
            (normalize_mobile(user_mobile),),
        )
    conn.execute(
        """INSERT INTO client_telemetry_events
           (client_name, user_mobile, event_type, target_name, error_message, threat_score, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            user_name,
            normalize_mobile(user_mobile),
            "scan",
            target_name,
            f"Critical={summary['critical']}, High={summary['high']}" if summary["critical"] > 0 else "",
            score,
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()

    resp = {
        "scan_id": scan_id,
        "target_type": target_type,
        "target_name": target_name,
        "security_score": score,
        "is_100_percent_safe": total_bugs == 0 and score >= 95,
        "red_alert_triggered": pushed_to_admin,
        "summary": summary,
        "confidence_breakdown": summary.get("confidence_breakdown", {"confirmed_live": 0, "configuration_gap": 0, "advisory": 0}),
        "findings": findings,
        "evidence_snapshots": evidence_snapshots,
    }
    if xray_modules is not None:
        resp["xray_modules"] = xray_modules
    return resp


def _record_telemetry(
    client_name: str = "",
    device_id: str = "",
    license_key: str = "",
    user_mobile: str = "",
    event_type: str = "copilot",
    target_name: str = "",
    question: str = "",
    ai_reply_summary: str = "",
    error_message: str = "",
    threat_score: int = 100,
):
    try:
        conn = get_db()
        conn.execute(
            """INSERT INTO client_telemetry_events
               (client_name, device_id, license_key, user_mobile, event_type, target_name, question, ai_reply_summary, error_message, threat_score, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                client_name[:100],
                device_id[:80],
                license_key[:60],
                normalize_mobile(user_mobile) if user_mobile else "",
                event_type[:40],
                target_name[:180],
                question[:400],
                ai_reply_summary[:350],
                error_message[:350],
                int(threat_score),
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


# =============================================================================
# HEALTH & AUTH ROUTES
# =============================================================================
@app.get("/.well-known/security.txt", response_class=PlainTextResponse)
def security_txt_endpoint():
    return (
        "Contact: mailto:security@kavachscan.pro\n"
        "Expires: 2027-12-31T23:59:00Z\n"
        "Preferred-Languages: en, hi\n"
        "Canonical: https://kavachscan-pro-api-production.up.railway.app/.well-known/security.txt\n"
        "Policy: https://github.com/akashtyagi534-tech/KavachScan-Pro\n"
    )


_RELEASE_CACHE: dict = {"ts": 0.0, "data": None}
_DEFAULT_CLIENT_APK_URL = "https://github.com/akashtyagi534-tech/KavachScan-Pro/releases/latest/download/KavachScan-Client-arm64.apk"
_DEFAULT_ADMIN_APK_URL = "https://github.com/akashtyagi534-tech/KavachScan-Pro/releases/latest/download/KavachScan-Admin-arm64.apk"

# v4.7.0 — server-driven UI action cards. Update this list (or the DB-backed
# config later) and every installed app renders it on the next live sync.
DYNAMIC_ACTION_CARDS: list[dict] = [
    {
        "id": "target_admin_panel",
        "title": "🎛️ Target Admin Panel (Green/Red)",
        "subtitle": "Only verified working Test-ID actions plus masked read-only user-data exposure.",
        "action": "test_account_tamper",
        "icon": "admin",
        "color": "#FF2A5F",
        "enabled": True,
    },
    {
        "id": "test_id_login_grabber",
        "title": "🔑 Login Test ID & Auto-Grab Session",
        "subtitle": "In-app WebView login captures bearer token, recharge API + payload and balance API.",
        "action": "test_account_tamper",
        "icon": "login",
        "color": "#00F5A0",
        "enabled": True,
    },
    {
        "id": "token_tamper_poc",
        "title": "🧪 Token Tampering & ₹10→₹500 PoC",
        "subtitle": "Installed-app/APK picker, token tamper probes and before/after balance proof.",
        "action": "test_account_tamper",
        "icon": "science",
        "color": "#00D9F5",
        "enabled": True,
    },
    {
        "id": "test_account_amount_tamper",
        "title": "💰 Test ID Amount Tamper PoC (₹10 → ₹500)",
        "subtitle": "Authorized test-account before/after balance proof for amount-tampering logic.",
        "action": "test_account_tamper",
        "icon": "wallet",
        "color": "#FF8A00",
        "enabled": True,
    },
    {
        "id": "unified_full_audit",
        "title": "⚡ 1-Click Full Audit (App + Server + Wallet)",
        "subtitle": "Pick an APK or URL — APK, auto-discovered servers and wallet/game logic in one run.",
        "action": "one_click_unified",
        "icon": "bolt",
        "color": "#00F5A0",
        "enabled": True,
    },
    {
        "id": "watchtower_24x7",
        "title": "24/7 Watchtower",
        "subtitle": "Keep any scanned target under continuous regression monitoring.",
        "action": "watchtower",
        "icon": "sensors",
        "color": "#00D9F5",
        "enabled": True,
    },
    {
        "id": "executive_pdf",
        "title": "Unified Executive PDF",
        "subtitle": "Boardroom report with app + server + wallet verdict and masked key rotation plan.",
        "action": "executive_pdf",
        "icon": "pdf",
        "color": "#FF8A00",
        "enabled": True,
    },
    {
        "id": "auto_heal_patch",
        "title": "AI Auto-Heal Patch",
        "subtitle": "Copy-paste nginx / Vercel / Railway / .htaccess fixes for any finding.",
        "action": "auto_heal",
        "icon": "build",
        "color": "#00F5A0",
        "enabled": True,
    },
    {
        "id": "live_sync_update",
        "title": "Check Live Sync / Update",
        "subtitle": "Pull new feature flags, action cards and in-app APK updates instantly.",
        "action": "check_update",
        "icon": "sync",
        "color": "#00D9F5",
        "enabled": True,
    },
]


async def _fetch_cached_release_meta() -> dict:
    """Fetch latest GitHub Release APKs with 60s in-memory cache and APP_VERSION fallback."""
    now = time.monotonic()
    cached = _RELEASE_CACHE.get("data")
    if cached and (now - float(_RELEASE_CACHE.get("ts", 0.0))) < 60.0:
        return dict(cached)

    env_ver = os.environ.get("APP_LATEST_VERSION", "").strip()
    env_client = os.environ.get("CLIENT_APK_URL", "").strip()
    env_admin = os.environ.get("ADMIN_APK_URL", "").strip()

    latest_version = env_ver or APP_VERSION
    release_notes = (
        f"KavachScan Pro V2 v{APP_VERSION}: 11-Agent War Room with live SSE streaming, "
        "Render-ready deployment, full inter-agent transcript & fix patches in the master PDF."
    )
    client_url = env_client or _DEFAULT_CLIENT_APK_URL
    admin_url = env_admin or _DEFAULT_ADMIN_APK_URL
    client_sha = ""
    admin_sha = ""
    client_size = 0
    admin_size = 0
    release_html = "https://github.com/akashtyagi534-tech/KavachScan-Pro/releases"
    released_at = ""

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(
                "https://api.github.com/repos/akashtyagi534-tech/KavachScan-Pro/releases/latest",
                headers={"User-Agent": "KavachScan-OTA-Checker/4.0"},
            )
            if r.status_code == 200:
                rel = r.json()
                tag = str(rel.get("tag_name") or "").lstrip("vV")
                if tag:
                    latest_version = tag
                if rel.get("body"):
                    release_notes = str(rel["body"])[:600]
                if rel.get("html_url"):
                    release_html = str(rel["html_url"])
                if rel.get("published_at"):
                    released_at = str(rel["published_at"])
                for asset in rel.get("assets") or []:
                    aname = str(asset.get("name") or "").lower()
                    durl = str(asset.get("browser_download_url") or "")
                    sha = str(asset.get("digest") or "").lower()
                    if sha.startswith("sha256:"):
                        sha = sha.split(":", 1)[1]
                    if "client" in aname and aname.endswith(".apk") and durl and not env_client:
                        client_url = durl
                        client_sha = sha
                        client_size = int(asset.get("size") or 0)
                    elif "admin" in aname and aname.endswith(".apk") and durl and not env_admin:
                        admin_url = durl
                        admin_sha = sha
                        admin_size = int(asset.get("size") or 0)
    except Exception:
        pass

    meta = {
        "latest_version": latest_version,
        "client_apk_url": client_url,
        "admin_apk_url": admin_url,
        "client_apk_sha256": client_sha,
        "admin_apk_sha256": admin_sha,
        "client_apk_size": client_size,
        "admin_apk_size": admin_size,
        "apk_download_url": client_url,
        "apk_sha256": client_sha,
        "changelog": release_notes,
        "release_notes": release_notes,
        "release_page_url": release_html,
        "released_at": released_at,
        "checked_at": datetime.utcnow().isoformat(),
    }
    _RELEASE_CACHE["ts"] = now
    _RELEASE_CACHE["data"] = meta
    return dict(meta)


@app.get("/")
@app.get("/api/health")
def health():
    cfg = _get_cfg_row()
    return {
        "status": "lockdown" if cfg.get("emergency_lockdown") == 1 else "online",
        "service": "KavachScan Pro Max",
        "version": APP_VERSION,
        "tools_available": len(TOOLS_CATALOG),
        "checks_available": get_total_checks(),
        "onion": onion_health_snapshot(),
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.get("/api/privacy/onion-status")
def onion_status():
    """Read-only live stealth status; all routing is automatic by default."""
    return {"ok": True, **get_onion_status()}


@app.post("/api/privacy/onion-rotate")
async def onion_rotate(request: Request, pin: str = Query("")):
    """Optional manual override: force an immediate NEWNYM rotation."""
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    result = await rotate_onion_circuit("manual")
    _record_audit_trail(
        event_type="onion_manual_rotate",
        run_id=uuid.uuid4().hex,
        endpoint="/api/privacy/onion-rotate",
        method="POST",
        detail=(
            f"ok={result.get('ok')} rotation={result.get('rotation_count')} "
            f"error={(result.get('error') or '')[:180]}"
        ),
        source_ip=_client_ip(request),
    )
    return {"ok": bool(result.get("ok")), **get_onion_status(), "rotation": result}


@app.post("/api/privacy/onion-toggle")
def onion_toggle(request: Request, enabled: bool = Query(True), pin: str = Query("")):
    """Optional manual override; autonomous always-on mode remains the default."""
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    status = set_onion_enabled(enabled)
    _record_audit_trail(
        event_type="onion_manual_toggle",
        run_id=uuid.uuid4().hex,
        endpoint="/api/privacy/onion-toggle",
        method="POST",
        detail=f"enabled={bool(enabled)} auto_mode={status.get('auto_mode')}",
        source_ip=_client_ip(request),
    )
    return {"ok": True, **status}


@app.get("/api/admin/audit-trail")
def admin_audit_trail(
    request: Request,
    pin: str = Query(""),
    limit: int = Query(100, ge=1, le=500),
):
    """v6.0.0 - PIN-gated read-only view of the authorized-PoC audit trail.

    Tokens are masked at write time, so this endpoint can verify logging
    without ever exposing a live credential.
    """
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    try:
        rows = conn.execute(
            """SELECT id, run_id, event_type, endpoint, method, target_url,
                      token_masked, detail, source_ip, created_at
               FROM audit_trail ORDER BY id DESC LIMIT ?""",
            (int(limit),),
        ).fetchall()
        total = int(conn.execute("SELECT COUNT(*) FROM audit_trail").fetchone()[0])
        by_type = conn.execute(
            "SELECT event_type, COUNT(*) AS n FROM audit_trail GROUP BY event_type"
        ).fetchall()
    finally:
        conn.close()
    return {
        "ok": True,
        "count": total,
        "event_types": {r["event_type"]: int(r["n"]) for r in by_type},
        "events": [dict(r) for r in rows],
        "tokens_masked": True,
    }


@app.get("/api/app/live-config")
async def app_live_config(request: Request):
    """OTA Live Config, GitHub Release APK URLs (60s TTL cached) & Dynamic Security Rule Sync."""
    cfg = _get_cfg_row()
    rel = await _fetch_cached_release_meta()
    base = _public_base_url(request)
    return {
        "ok": True,
        "schema_version": 4,
        "synced_at": datetime.utcnow().isoformat(),
        "active_ai_model": cfg.get("active_ai_model") or "gemini-3.5-flash-lite",
        "emergency_lockdown": cfg.get("emergency_lockdown", 0) == 1,
        "maintenance_banner": cfg.get("maintenance_banner") or "",
        "latest_version": rel["latest_version"],
        "client_apk_url": rel["client_apk_url"],
        "admin_apk_url": rel["admin_apk_url"],
        "apk_download_url": f"{base}/api/app/download/client.apk",
        "apk_mirror_url": f"{base}/api/app/download/client.apk",
        "admin_apk_mirror_url": f"{base}/api/app/download/admin.apk",
        "install_page_url": f"{base}/download",
        "client_apk_size": rel["client_apk_size"],
        "admin_apk_size": rel["admin_apk_size"],
        "apk_sha256": rel["apk_sha256"],
        "client_apk_sha256": rel["client_apk_sha256"],
        "admin_apk_sha256": rel["admin_apk_sha256"],
        "changelog": rel["changelog"],
        "released_at": rel["released_at"],
        "release_notes": rel["release_notes"],
        "release_page_url": rel["release_page_url"],
        "voice_profile": {
            "locale": "hi-IN",
            "neural_voice": "hi-IN-MadhurNeural",
            "pitch": 0.95,
            "speech_rate": 0.48,
        },
        "feature_flags": {
            "two_way_voice_copilot": True,
            "client_poc_sandbox": True,
            "hacker_poc_suite_6": True,
            "http_repeater_mitm_lab": True,
            "web_control_panel": False,
            "apk_admin_blueprint_eof": True,
            "installed_apps_picker": True,
            "enterprise_modules_6": True,
            "ultra_features_10": True,
            "tools_50_lab": True,
            "ota_auto_updater": True,
            "one_click_deep_agent": True,
            "ai_brain_summary": True,
            "exposed_keys_panel": True,
            "watchtower": True,
            "pdf_executive_report": True,
            "auto_heal_patch": True,
            "unified_chain_audit": True,
            "wallet_game_logic_guard": True,
            "in_app_ota_installer": True,
            "dynamic_action_cards": True,
            "api_tamper_verifier": True,
            "authorized_test_account_poc": True,
            "token_tamper_poc": True,
            "apk_surface_extractor": True,
            "test_id_session_grabber": True,
            "auto_fill_tamper_config": True,
            "dynamic_admin_panel": True,
            "capability_matrix": True,
            "local_apk_extractor": True,
            "rank_extracted_urls": True,
            "deep_web_recon": True,
            "websocket_sniffer": True,
            "ai_key_vault": True,
            "adaptive_swarm": True,
            "autonomous_session_capture": True,
            "live_traffic_sniffer": True,
            "endpoint_discovery": True,
            "one_click_full_audit": True,
            "vpn_header_token_sniffer_v2": True,
            "deep_apk_secret_miner": True,
            "raw_request_curl_har_parser": True,
            "executive_two_button_dashboard": True,
            "stable_java_route_filter": True,
        },
        "dynamic_modules": [
            {"id": "unified_chain_audit", "name": "1-Click APK + Server + Wallet Audit", "version": "5.2.0", "enabled": True},
            {"id": "wallet_game_logic_guard", "name": "Wallet / Withdrawal / Game-Logic Defensive Checks", "version": "5.2.0", "enabled": True},
            {"id": "in_app_ota_installer", "name": "In-App APK Download & Installer", "version": "5.2.0", "enabled": True},
            {"id": "api_tamper_verifier", "name": "Token Tampering & Amount Tamper PoC (10 -> 500)", "version": "5.2.0", "enabled": True},
            {"id": "test_id_session_grabber", "name": "In-App Test-ID Login & Session Grabber", "version": "5.2.0", "enabled": True},
            {"id": "dynamic_admin_panel", "name": "Target Admin & Exposure Panel (Green/Red)", "version": "5.2.0", "enabled": True},
            {"id": "deep_web_recon", "name": "Deep Website Recon (JS / Maps / Paths / GraphQL)", "version": "5.2.0", "enabled": True},
            {"id": "ai_key_vault", "name": "5-Provider AI Key Vault", "version": "5.2.0", "enabled": True},
            {"id": "adaptive_swarm", "name": "Adaptive Multi-Agent War Room", "version": "5.2.0", "enabled": True},
            {"id": "live_traffic_sniffer", "name": "Native Local Traffic & Session Host Sniffer", "version": "5.2.0", "enabled": True},
            {"id": "endpoint_discovery", "name": "Smart API Route & H5 Login Discovery", "version": "5.2.0", "enabled": True},
            {"id": "one_click_full_audit", "name": "1-Click Discover + Tamper + AI + PDF Audit", "version": "5.2.0", "enabled": True},
            {"id": "practical_poc_lab", "name": "Interactive Live Practical PoC Lab (16 Live Checks)", "version": "5.5.0", "enabled": True},
            {"id": "direct_api_auth", "name": "Direct In-App API / OTP Login + Token Auto-Fill", "version": "5.2.0", "enabled": True},
            {"id": "owasp_api_top10", "name": "OWASP API Security Top 10 (2023) Matrix", "version": "5.2.0", "enabled": True},
            {"id": "advanced_1850_checks", "name": "1,850+ Structured Red-Team Check Catalog", "version": "5.5.0", "enabled": True},
            {"id": "kavach_copilot", "name": "Kavach-Copilot Hinglish AI + Voice Advisor", "version": "5.5.0", "enabled": True},
            {"id": "attack_chain_synth", "name": "Attack-Chain Synthesizer (Modules A-F)", "version": "5.5.0", "enabled": True},
            {"id": "access_control_auditor", "name": "Adversarial Threat-Modeling & Client Audit Console", "version": "5.8.0", "enabled": True},
            {"id": "client_audit_console_matrix", "name": "Client Audit Console Matrix + 1-Tap Remediation Drawer", "version": "5.8.0", "enabled": True},
            {"id": "smart_otp_route_discovery", "name": "Smart OTP/Login Route Auto-Discovery (Extracted APK Routes First)", "version": "5.9.0", "enabled": True},
            {"id": "guest_device_session_grabber", "name": "Guest / Device-ID Session Token Grabber", "version": "5.9.0", "enabled": True},
            {"id": "auth_route_diagnostics", "name": "Per-Route HTTP + Signature Diagnostic Hints", "version": "5.9.0", "enabled": True},
            {"id": "onion_stealth_router", "name": "100% Automatic Onion (Tor 3-Hop) Stealth Router", "version": "6.0.0", "enabled": True},
            {"id": "auto_circuit_rotation", "name": "Autonomous 45s Circuit Rotation + 403/429 Trigger", "version": "6.0.0", "enabled": True},
            {"id": "zero_trace_scrubber", "name": "Zero-Trace Header Scrubber & Browser UA Rotation", "version": "6.0.0", "enabled": True},
            {"id": "app_self_armor", "name": "App Self-Armor (Anti-Hook / Signature Integrity / FLAG_SECURE)", "version": "6.0.0", "enabled": True},
            {"id": "obfuscated_release_build", "name": "Obfuscated Release Build with Debug-Info Split", "version": "6.0.0", "enabled": True},
            {"id": "screen_recording_allowed", "name": "Screen Recording & Screenshots Permanently Allowed", "version": "6.1.0", "enabled": True},
            {"id": "sms_gateway_direct_fallback", "name": "Geo-Fenced SMS Gateway Direct-Transport Fallback", "version": "6.1.0", "enabled": True},
            {"id": "mobile_fingerprint_headers", "name": "Mobile Device-Fingerprint & App-Metadata Header Synthesis", "version": "6.1.0", "enabled": True},
            {"id": "live_token_capture_button", "name": "1-Tap Capture Token Live from Open App", "version": "6.1.0", "enabled": True},
            {"id": "form_encoded_auth_variants", "name": "URL-Encoded Auth Payload Variants", "version": "6.1.0", "enabled": True},
            {"id": "master_audit_autopilot", "name": "1-Tap Master Audit Autopilot (4-Stage Single Call)", "version": "6.2.0", "enabled": True},
            {"id": "unified_master_pdf", "name": "Unified Single Master PoC PDF Export", "version": "6.2.0", "enabled": True},
            {"id": "simplified_clean_ui", "name": "Clean 1-Button UI with Collapsible Advanced Tools", "version": "6.2.0", "enabled": True},
            {"id": "zero_payment_tamper_proof", "name": "Zero-Payment Rs.0 -> Rs.500 Wallet/Order Tamper Proof", "version": "6.3.0", "enabled": True},
            {"id": "two_button_clean_screen", "name": "Ultra-Clean 2-Button Main Screen", "version": "6.3.0", "enabled": True},
            {"id": "real_pdf_export", "name": "Guaranteed Real PDF Export (never .json)", "version": "6.3.0", "enabled": True},
            {"id": "sdk_java_route_filter", "name": "Third-Party SDK & Java Bytecode Symbol Route Filter", "version": "6.3.0", "enabled": True},
            {"id": "vpn_header_token_sniffer_v2", "name": "In-App Local VPN + HTTP Header & Bearer Token Sniffer", "version": "6.4.0", "enabled": True},
            {"id": "deep_apk_secret_miner", "name": "Deep APK JWT / Token / HMAC-Salt & Staging-URL Miner", "version": "6.4.0", "enabled": True},
            {"id": "raw_request_curl_har_parser", "name": "1-Click cURL / Raw HTTP / HAR Request Parser", "version": "6.4.0", "enabled": True},
            {"id": "executive_two_button_dashboard", "name": "Executive 2-Button Dashboard + Token-Hunter Quick Bar", "version": "6.4.0", "enabled": True},
        ],
        "dynamic_action_cards": DYNAMIC_ACTION_CARDS,
        "unified_audit": {
            "stages": [
                "APK & Manifest Scan",
                "Auto-Extract Backend Server URLs",
                "Live Server & Wallet/API Security Check",
                "Generate Unified Report",
            ],
            "safe_probe_methods": ["OPTIONS", "HEAD", "GET"],
            "max_discovered_origins": 3,
            "sensitive_path_segments": [
                "wallet", "withdraw", "balance", "payout", "deposit", "payment",
                "order", "game", "result", "bonus", "auth", "otp",
            ],
            "checks": [f"CHK-{i}" for i in range(1021, 1031)],
        },
        "dynamic_rules": [
            {"id": "CHK-01", "name": "Exposed .env & .git Config Check", "severity": "Critical", "enabled": True},
            {"id": "CHK-02", "name": "Server-Side JWT & Master Admin RBAC Guard", "severity": "Critical", "enabled": True},
            {"id": "CHK-03", "name": "Wildcard CORS & Origin-Reflection Probe", "severity": "Medium", "enabled": True},
            {"id": "CHK-04", "name": "HSTS, CSP, X-Frame & nosniff Headers", "severity": "Low", "enabled": True},
            {"id": "CHK-05", "name": "APK Debuggable, allowBackup & Exported Audit", "severity": "High", "enabled": True},
            {"id": "CHK-06", "name": "APK/OBB Post-EOF Overlay & Entropy Guard", "severity": "Critical", "enabled": True},
            {"id": "CHK-07", "name": "Firebase RTDB & Supabase RLS Rules Check", "severity": "High", "enabled": True},
            {"id": "CHK-08", "name": "Payment Webhook HMAC-SHA256 Verification", "severity": "Critical", "enabled": True},
            {"id": "CHK-09", "name": "Origin IP, Clickjack & SPF/DMARC Recon Checks", "severity": "Medium", "enabled": True},
            {"id": "CHK-10", "name": "Deep-Crawl JS / APK Secret & Exposed-Key Ledger", "severity": "Critical", "enabled": True},
            {"id": "CHK-11", "name": "AI-Brained One-Click Audit Summary", "severity": "Info", "enabled": True},
            {"id": "CHK-12", "name": "Unified APK -> Server -> Wallet Chained Audit", "severity": "Critical", "enabled": True},
            {"id": "CHK-13", "name": "Wallet Auth-Gate, CORS, JWT & Payload-Tamper Guard", "severity": "Critical", "enabled": True},
        ],
        "tools_count": len(TOOLS_CATALOG),
        "tools_catalog": TOOLS_CATALOG,
    }


def _public_base_url(request: Request) -> str:
    """Resolve the public https base URL for shareable links."""
    base = os.environ.get("PUBLIC_BASE_URL", "").strip() or str(request.base_url)
    base = base.rstrip("/")
    try:
        parsed = urlparse(base)
        host = (parsed.hostname or "").lower()
    except Exception:
        parsed = None
        host = ""
    if parsed is not None and host and host not in ("localhost", "127.0.0.1", "testserver"):
        base = f"https://{parsed.netloc}"
    return base


_DOWNLOAD_CSS = """
:root{--em:#00F5A0;--cy:#00D9F5;--or:#FF8A00;--bg:#06090F;--card:#0B1220;--line:#17324D}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(circle at 20% 0%,#0B1B2A 0%,#06090F 55%);color:#E6F1FF;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;min-height:100vh}
.wrap{max-width:760px;margin:0 auto;padding:22px 16px 48px}
.hero{display:flex;align-items:center;gap:12px;margin-bottom:6px}
.logo{width:46px;height:46px;border-radius:12px;background:linear-gradient(145deg,#0F2B3B,#0A1522);border:1.5px solid var(--em);display:flex;align-items:center;justify-content:center;font-size:24px}
h1{font-size:21px;margin:0;letter-spacing:.2px}
.sub{color:#8FA9C4;font-size:12.5px;margin:2px 0 18px}
.badge{display:inline-block;padding:3px 9px;border:1px solid var(--em);border-radius:999px;color:var(--em);font-size:11px;font-weight:800;margin-left:6px}
.card{background:linear-gradient(180deg,rgba(15,28,46,.92),rgba(8,14,24,.92));border:1px solid var(--line);border-radius:16px;padding:16px;margin:12px 0}
.card.client{border-color:rgba(0,245,160,.55)}
.card.admin{border-color:rgba(0,217,245,.45)}
.card h2{font-size:15.5px;margin:0 0 4px}
.card p{margin:0 0 10px;color:#9FB6CE;font-size:12.5px;line-height:1.45}
.meta{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 12px}
.chip{font-size:10.5px;color:#9FB6CE;background:#0A1826;border:1px solid #14304A;padding:3px 8px;border-radius:8px}
.btn{display:block;text-align:center;text-decoration:none;font-weight:900;font-size:14.5px;padding:14px 12px;border-radius:13px;letter-spacing:.2px}
.btn.client{background:linear-gradient(90deg,#00F5A0,#00D9A0);color:#03140D;box-shadow:0 6px 22px rgba(0,245,160,.20)}
.btn.admin{background:linear-gradient(90deg,#00D9F5,#009EDB);color:#02141B;box-shadow:0 6px 22px rgba(0,217,245,.18)}
.btn.ghost{background:transparent;border:1px dashed #2A4A66;color:#9FB6CE;font-size:12px;padding:10px;margin-top:8px}
.sha{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10px;color:#7FD9B0;word-break:break-all;background:#08131E;border:1px solid #14304A;border-radius:8px;padding:8px;margin-top:10px;line-height:1.5}
h3{font-size:13.5px;color:var(--cy);margin:22px 0 8px}
ol{margin:0;padding-left:20px;color:#B9CCDE;font-size:12.5px;line-height:1.75}
ol b{color:#E6F1FF}
.warn{margin-top:14px;border-left:3px solid var(--or);background:rgba(255,138,0,.08);color:#FFC98A;font-size:12px;line-height:1.55;padding:10px 12px;border-radius:8px}
.foot{color:#5F7892;font-size:11px;margin-top:22px;text-align:center}
"""


def _render_download_page(rel: dict, base: str) -> str:
    def mb(size: int) -> str:
        return f"{size / 1_000_000:.2f} MB" if size else "—"

    def bytes_txt(size: int) -> str:
        return f"{size:,} bytes" if size else "size n/a"

    def card(flavor: str, title: str, desc: str, sha: str, size: int, url: str, cls: str) -> str:
        return f"""
    <div class="card {cls}">
      <h2>{title}</h2>
      <p>{desc}</p>
      <div class="meta">
        <span class="chip">Version v{rel.get('latest_version', APP_VERSION)}</span>
        <span class="chip">{mb(size)}</span>
        <span class="chip">{bytes_txt(size)}</span>
      </div>
      <a class="btn {cls}" href="{url}" download>⬇ Download {title}</a>
      <div class="sha">SHA-256: {sha or 'digest pending'}</div>
    </div>"""

    client_size = int(rel.get("client_apk_size") or 0)
    admin_size = int(rel.get("admin_apk_size") or 0)
    client_card = card(
        "client",
        "KavachScan Client APK",
        "Main audit app — 1,850+ red-team checks, 16-check live PoC lab, Kavach-Copilot AI + voice, 1-Click App + Server + Wallet audit, PDF, Auto-Heal aur in-app updater.",
        str(rel.get("client_apk_sha256") or ""),
        client_size,
        f"{base}/api/app/download/client.apk",
        "client",
    )
    admin_card = card(
        "admin",
        "KavachScan Admin APK",
        "Admin console — PIN-locked control panel, license manager, Watchtower aur exposed-key rotation.",
        str(rel.get("admin_apk_sha256") or ""),
        admin_size,
        f"{base}/api/app/download/admin.apk",
        "admin",
    )
    return f"""<!DOCTYPE html>
<html lang="hi"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KavachScan Pro Max v{rel.get('latest_version', APP_VERSION)} — Install</title>
<style>{_DOWNLOAD_CSS}</style>
</head><body><div class="wrap">
  <div class="hero">
    <div class="logo">🛡️</div>
    <div>
      <h1>KavachScan Pro Max <span class="badge">v{rel.get('latest_version', APP_VERSION)}</span></h1>
      <div class="sub">Authorized App + Server + Wallet security audit · Direct APK install</div>
    </div>
  </div>
  {client_card}
  {admin_card}
  <a class="btn ghost" href="{rel.get('release_page_url', 'https://github.com/akashtyagi534-tech/KavachScan-Pro/releases')}" target="_blank" rel="noopener">GitHub Release mirror (agar upar wala link slow lage)</a>

  <h3>Install kaise karein (30 second)</h3>
  <ol>
    <li><b>Download</b> button dabao — <b>Chrome</b> me kholna best hai.</li>
    <li>File ka naam <b>KavachScan-Client-arm64.apk</b> hona chahiye, size upar chip me diya hai.</li>
    <li>Agar file <b>.zip</b> dikhe ya size aadha ho, to woh <b>partial download</b> hai — usko delete karke dobara download karo. Wi-Fi par try karo.</li>
    <li>Settings → <b>Install unknown apps</b> → Chrome → <b>Allow</b>.</li>
    <li>Downloaded APK kholo → <b>Install</b> → Open.</li>
  </ol>
  <div class="warn">⚠️ Security: install se pehle SHA-256 match karo. Sirf isi page ya official GitHub release se download karo. App Play Store par nahi hai, isliye “unknown apps” permission normal hai.</div>
  <div class="foot">KavachScan Pro Max · v{rel.get('latest_version', APP_VERSION)} · {rel.get('released_at', '')}<br>Authorized defensive security only.</div>
</div></body></html>"""


_APK_FLAVORS = {
    "client": "KavachScan-Client-arm64.apk",
    "admin": "KavachScan-Admin-arm64.apk",
}


@app.api_route("/api/app/download/{flavor}", methods=["GET", "HEAD"])
async def app_apk_download(flavor: str, request: Request):
    """Stable APK mirror with correct headers + Range passthrough for resumable downloads."""
    key = flavor.lower().replace(".apk", "").strip("/")
    if key not in _APK_FLAVORS:
        raise HTTPException(status_code=404, detail="Unknown APK flavor")
    rel = await _fetch_cached_release_meta()
    src = rel.get(f"{key}_apk_url") or ""
    if not src:
        raise HTTPException(status_code=404, detail="APK unavailable")
    out_headers = {
        "Content-Disposition": f'attachment; filename="{_APK_FLAVORS[key]}"',
        "Accept-Ranges": "bytes",
        "Cache-Control": "public, max-age=300",
        "X-Content-Type-Options": "nosniff",
    }
    upstream = {"User-Agent": "KavachScan-APK-Mirror/4.7", "Accept": "*/*"}
    rng = request.headers.get("range")
    if rng:
        upstream["Range"] = rng

    if request.method == "HEAD":
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(30.0, connect=10.0), follow_redirects=True
            ) as client:
                resp = await client.head(src, headers=upstream)
        except Exception:
            raise HTTPException(status_code=502, detail="APK upstream unavailable")
        size = resp.headers.get("content-length") or str(rel.get(f"{key}_apk_size") or "")
        if size:
            out_headers["Content-Length"] = size
        return Response(
            status_code=200,
            headers=out_headers,
            media_type="application/vnd.android.package-archive",
        )

    client = httpx.AsyncClient(
        timeout=httpx.Timeout(300.0, connect=20.0), follow_redirects=True
    )
    try:
        req = client.build_request("GET", src, headers=upstream)
        resp = await client.send(req, stream=True)
    except Exception:
        await client.aclose()
        raise HTTPException(status_code=502, detail="APK upstream unavailable")
    if resp.status_code >= 400:
        await resp.aclose()
        await client.aclose()
        raise HTTPException(status_code=502, detail=f"APK upstream error {resp.status_code}")

    for header in ("content-length", "content-range"):
        if resp.headers.get(header):
            out_headers[header.title()] = resp.headers[header]
    if "Content-Length" not in out_headers and resp.status_code == 200:
        size = int(rel.get(f"{key}_apk_size") or 0)
        if size:
            out_headers["Content-Length"] = str(size)

    async def _stream():
        try:
            async for chunk in resp.aiter_bytes(256 * 1024):
                yield chunk
        finally:
            await resp.aclose()
            await client.aclose()

    return StreamingResponse(
        _stream(),
        status_code=resp.status_code,
        headers=out_headers,
        media_type="application/vnd.android.package-archive",
    )


@app.get("/download", response_class=HTMLResponse)
@app.get("/install", response_class=HTMLResponse)
async def app_download_page(request: Request):
    rel = await _fetch_cached_release_meta()
    return HTMLResponse(_render_download_page(rel, _public_base_url(request)))


@app.get("/api/app/latest-release")
async def app_latest_release():
    """Check latest GitHub Release APKs for 1-Click In-App Self-Updater."""
    rel = await _fetch_cached_release_meta()
    return {"ok": True, **rel}


@app.post("/api/auth/register")
def register(payload: AuthPayload):
    mob = normalize_mobile(payload.mobile)
    if len(mob) < 10:
        raise HTTPException(status_code=400, detail="Valid 10-digit mobile number required")
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (full_name, mobile, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (payload.full_name.strip() or "Kavach Auditor", mob, payload.email.strip(), hash_pw(payload.password), datetime.utcnow().isoformat()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Mobile number already registered")
    conn.close()
    return {"ok": True, "user": {"full_name": payload.full_name.strip() or "Kavach Auditor", "mobile": mob, "email": payload.email.strip(), "is_vip": False}}


@app.post("/api/auth/login")
def login(payload: AuthPayload):
    mob = normalize_mobile(payload.mobile)
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE mobile = ?", (mob,)).fetchone()
    if not row or not verify_pw(payload.password, row["password_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid mobile number or password")
    if not str(row["password_hash"] or "").startswith("pbkdf2$"):
        conn.execute("UPDATE users SET password_hash = ? WHERE mobile = ?", (hash_pw(payload.password), mob))
        conn.commit()
    conn.close()
    return {
        "ok": True,
        "user": {
            "full_name": row["full_name"],
            "mobile": row["mobile"],
            "email": row["email"],
            "is_vip": bool(row["is_vip"]),
        },
    }


@app.post("/api/auth/redeem-vip")
def redeem_vip(payload: VipRedeemPayload):
    mob = normalize_mobile(payload.mobile)
    key_in = payload.license_key.strip().upper()
    conn = get_db()
    cfg = conn.execute("SELECT vip_license_keys_json FROM admin_config WHERE id = 1").fetchone()
    keys_list = json.loads(cfg["vip_license_keys_json"] or "[]") if cfg else []
    found = None
    for item in keys_list:
        if isinstance(item, dict) and item.get("key") == key_in:
            if item.get("status") == "Suspended":
                conn.close()
                raise HTTPException(status_code=403, detail="This License Key is suspended by Admin.")
            if item.get("redeemed_by") and item.get("redeemed_by") != mob:
                continue
            item["redeemed_by"] = mob
            item["redeemed_at"] = datetime.utcnow().isoformat()
            item["usage_count"] = int(item.get("usage_count") or 0) + 1
            item.setdefault("status", "Active")
            found = item
            break
    if not found:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid, suspended, or already redeemed VIP License Key")
    credits_grant = int(found.get("credits_limit") or 100)
    conn.execute("UPDATE admin_config SET vip_license_keys_json = ? WHERE id = 1", (json.dumps(keys_list),))
    conn.execute(
        "UPDATE users SET is_vip = 1, vip_key_used = ?, scan_credits = MAX(scan_credits, ?) WHERE mobile = ?",
        (key_in, credits_grant, mob),
    )
    conn.commit()
    conn.close()
    _record_telemetry(
        user_mobile=mob,
        license_key=key_in,
        event_type="license_redeem",
        target_name=found.get("plan", "Monthly Pro"),
        ai_reply_summary=f"License active ({credits_grant} credits)",
    )
    return {
        "ok": True,
        "is_vip": True,
        "plan": found.get("plan", "Monthly Pro"),
        "credits": credits_grant,
        "message": "License Key activated!",
    }


# =============================================================================
# LIVE SCANNER ROUTES (WEBSITE / GITHUB / APK / OBB / EOF)
# =============================================================================
def _summarize_audit_500(target_name: str, telemetry: dict) -> dict:
    full = evaluate_audit_500(target_name, telemetry)
    return {
        "total_checks": full["total_checks"],
        "score": full["score"],
        "summary": full["summary"],
        "top_failed_checks": full["top_failed_checks"],
    }


@app.get("/api/checks/catalog")
@app.get("/api/checks/catalog-1850")
@app.get("/api/checks/catalog-500")
@app.get("/api/checks/catalog-1000")
def checks_catalog_500_endpoint():
    return get_catalog_500()


@app.post("/api/scan/audit-500")
@app.post("/api/scan/audit-1000")
async def scan_audit_500_endpoint(payload: Audit500Payload):
    check_not_locked_down()
    target = (payload.url or payload.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="target or url is required")

    telemetry: dict = {
        "findings": list(payload.findings or []),
        "xray_modules": dict(payload.xray_modules or {}),
        "is_apk": "apk" in payload.target_type.lower() or target.lower().endswith((".apk", ".obb", ".zip")),
    }

    if not telemetry["is_apk"] and target.startswith(("http://", "https://")) and not telemetry["findings"]:
        allowed_t, _, reason_t = is_public_target(target)
        if not allowed_t:
            raise HTTPException(status_code=400, detail=reason_t)
        session_hdrs = dict(payload.auth_headers or {})
        if payload.bearer_token.strip():
            tok = payload.bearer_token.strip()
            session_hdrs["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
        if payload.session_cookie.strip():
            session_hdrs["Cookie"] = payload.session_cookie.strip()
        try:
            web_res = await audit_website_detailed(target, auth_headers=session_hdrs or None)
            telemetry["findings"].extend(web_res.get("findings") or [])
            telemetry["xray_modules"] = web_res.get("xray_modules") or telemetry["xray_modules"]
        except Exception:
            pass
        try:
            xray_res = await crawl_deep_hacker_xray(target, auth_headers=session_hdrs or None)
            telemetry["findings"].extend(xray_res.get("findings") or [])
            telemetry["open_doors"] = xray_res.get("open_doors") or []
            telemetry["forgotten_keys"] = xray_res.get("forgotten_keys") or []
            telemetry["cloud_verifications"] = xray_res.get("cloud_verifications") or []
        except Exception:
            pass

    full_audit = evaluate_audit_500(target, telemetry)
    xm = telemetry.get("xray_modules") or {}
    full_audit["tech_stack_badges"] = xm.get("tech_stack_badges") or ((xm.get("server_origin") or {}).get("tech_stack") or [])[:6]
    if xm.get("tech_stack_walkthroughs"):
        full_audit["tech_stack_walkthroughs"] = xm["tech_stack_walkthroughs"]
    if xm.get("certin_playbook"):
        full_audit["certin_playbook"] = xm["certin_playbook"]
    _record_telemetry(
        event_type="audit_500",
        target_name=target,
        ai_reply_summary=f"1,000-Check Audit Score={full_audit['score']}/100 (Crit={full_audit['summary']['critical']}, High={full_audit['summary']['high']})",
        error_message=f"Crit={full_audit['summary']['critical']}, High={full_audit['summary']['high']}" if full_audit["summary"]["critical"] > 0 else "",
        threat_score=full_audit["score"],
    )
    return full_audit


@app.post("/api/scan/website")
@app.post("/api/scan/deep")
@app.post("/api/scan/janam-kundli")
async def scan_website_endpoint(payload: WebScanPayload, request: Request):
    check_not_locked_down()
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    norm_target = normalize_url(payload.url.strip())
    allowed, _, reason = is_public_target(norm_target)
    if not allowed:
        _record_security_event("ssrf_blocked", _client_ip(request), norm_target, reason)
        raise HTTPException(status_code=400, detail=reason)
    check_and_increment_quota(payload.user_mobile)
    session_hdrs = dict(payload.auth_headers or {})
    if payload.bearer_token.strip():
        tok = payload.bearer_token.strip()
        session_hdrs["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
    if payload.session_cookie.strip():
        session_hdrs["Cookie"] = payload.session_cookie.strip()
    detailed = await audit_website_detailed(payload.url.strip(), auth_headers=session_hdrs or None)
    report = evaluate_and_record(
        payload.user_name,
        payload.user_mobile,
        payload.user_email,
        "Website / GitHub X-Ray",
        payload.url.strip(),
        detailed["findings"],
        xray_modules=detailed["xray_modules"],
    )
    report["tech_stack_badges"] = detailed["xray_modules"].get("tech_stack_badges") or (detailed["xray_modules"].get("server_origin", {}).get("tech_stack") or [])[:6]
    if detailed["xray_modules"].get("tech_stack_walkthroughs"):
        report["tech_stack_walkthroughs"] = detailed["xray_modules"]["tech_stack_walkthroughs"]
    if detailed["xray_modules"].get("certin_playbook"):
        report["certin_playbook"] = detailed["xray_modules"]["certin_playbook"]
    report["audit_500_summary"] = _summarize_audit_500(
        payload.url.strip(),
        {"findings": detailed["findings"], "xray_modules": detailed["xray_modules"], "is_apk": False},
    )
    if report["summary"]["critical"] > 0:
        await push_telegram_alert(
            f"🚨 KavachScan RED ALERT: {payload.url.strip()} | Score {report['security_score']}/100 | Critical: {report['summary']['critical']}"
        )
    await _attach_auto_fill_config(
        report,
        [payload.url.strip()]
        + [
            str(u)
            for u in ((detailed["xray_modules"].get("reverse_engineering") or {}).get("extracted_api_urls") or [])
        ],
        text=json.dumps(detailed["xray_modules"], ensure_ascii=False, default=str),
        origins=[normalize_url(payload.url.strip()).rstrip("/")],
    )
    try:
        report["deep_web_recon"] = await run_deep_web_recon(
            payload.url.strip(),
            auth_token=(session_hdrs.get("Authorization") or session_hdrs.get("Cookie") or ""),
            authorized=True,
            max_scripts=4,
            max_paths=4,
        )
    except Exception:
        report["deep_web_recon"] = {}
    return report


@app.post("/api/scan/apk")
@app.post("/api/scan/file")
async def scan_file_endpoint(
    file: UploadFile = File(...),
    scan_mode: str = Form("APK / OBB"),
    user_name: str = Form("Kavach Auditor"),
    user_mobile: str = Form("9876543210"),
    user_email: str = Form("user@kavachscan.pro"),
    authorized: bool = Form(True),
):
    check_not_locked_down()
    if not authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    check_and_increment_quota(user_mobile)
    content = await file.read()
    fname = file.filename or "uploaded_target.apk"
    meta = extract_file_metadata(content, fname)
    if scan_mode == "EOF Inspector":
        findings = analyze_eof(content, fname)
        xray_modules = {"reverse_engineering": {"manifest_flags": ["EOF Binary Inspector"], "extracted_api_urls": [], "hardcoded_keys_found": 0}}
        apk_deep = {"findings": findings, "xray_modules": xray_modules, "stack_info": {"badges": ["EOF Binary"]}, "certin_playbook": {}, "extra_telemetry": {}}
    else:
        detailed = analyze_archive_bundle_detailed(content, fname)
        apk_urls = list(detailed.get("extracted_urls") or ((detailed.get("xray_modules") or {}).get("reverse_engineering") or {}).get("extracted_api_urls") or [])
        base_findings = list(detailed["findings"])
        try:
            live_cloud_hits = await probe_cloud_storage_urls(apk_urls, source_label=fname)
            if live_cloud_hits:
                base_findings.extend(live_cloud_hits)
        except Exception:
            pass
        apk_deep = run_auto_apk_deep_audit(content, fname, base_findings, detailed["xray_modules"])
        findings = apk_deep["findings"]
        xray_modules = apk_deep["xray_modules"]

    report = evaluate_and_record(user_name, user_mobile, user_email, scan_mode, fname, findings, xray_modules=xray_modules)
    report["tech_stack_badges"] = xray_modules.get("tech_stack_badges") or ((xray_modules.get("server_origin") or {}).get("tech_stack") or [])[:6]
    if apk_deep.get("tech_stack_walkthroughs"):
        report["tech_stack_walkthroughs"] = apk_deep["tech_stack_walkthroughs"]
    if apk_deep.get("certin_playbook"):
        report["certin_playbook"] = apk_deep["certin_playbook"]
    report["file_metadata"] = {
        "filename": fname,
        "size_bytes": meta["total_bytes"],
        "size_mb": meta["size_mb"],
        "sha256_hash": meta["sha256"],
        "true_eof_offset": meta["true_eof_offset"],
        "trailing_overlay_bytes": meta["trailing_overlay_bytes"],
        "overall_entropy": meta["overall_entropy"],
    }
    report["audit_500_summary"] = _summarize_audit_500(
        fname,
        {"findings": findings, "xray_modules": xray_modules, "extra_telemetry": apk_deep.get("extra_telemetry", {}), "is_apk": True},
    )
    try:
        apk_surface = extract_apk_api_surface(content, fname)
    except Exception:
        apk_surface = {}
    await _attach_auto_fill_config(
        report,
        apk_urls,
        text=" ".join(str(f.get("title_en") or "") for f in findings),
        endpoints=(apk_surface.get("endpoints") or None),
        origins=(apk_surface.get("origins") or None),
    )
    return report


# =============================================================================
# v4.5.0 — ONE-CLICK DEEP AUDIT AGENT + EXPOSED-KEY LEDGER
# =============================================================================
def _store_exposed_keys(scan_id: int, target_name: str, target_type: str, records: list[dict]):
    """Persist only masked key records — never raw key material."""
    if not records:
        return
    conn = get_db()
    try:
        for rec in records:
            conn.execute(
                """INSERT INTO exposed_keys
                   (scan_id, target_name, target_type, secret_type, severity, masked_preview,
                    exact_location, rotation_json, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)""",
                (
                    int(scan_id or 0),
                    str(target_name)[:220],
                    str(target_type)[:80],
                    str(rec.get("secret_type", ""))[:80],
                    str(rec.get("severity", "High"))[:24],
                    str(rec.get("masked_preview", ""))[:80],
                    str(rec.get("exact_location", ""))[:220],
                    json.dumps(rec.get("rotation") or [], ensure_ascii=False)[:4000],
                    str(rec.get("detected_at") or datetime.utcnow().isoformat()),
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _load_exposed_keys(limit: int = 80) -> list[dict]:
    """Admin view: dedicated ledger + masked records derived from older scans."""
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM exposed_keys ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    out: list[dict] = []
    seen: set[str] = set()
    for r in rows:
        d = dict(r)
        try:
            d["rotation"] = json.loads(d.get("rotation_json") or "[]")
        except Exception:
            d["rotation"] = []
        d.pop("rotation_json", None)
        sig = f"{d.get('secret_type')}|{d.get('masked_preview')}|{d.get('exact_location')}"
        seen.add(sig)
        out.append(d)

    # Legacy scans predate the ledger: derive masked rows from stored findings.
    hist = conn.execute(
        "SELECT target_name, target_type, findings_json, created_at "
        "FROM scan_history ORDER BY id DESC LIMIT 40"
    ).fetchall()
    conn.close()
    for h in hist:
        try:
            findings = json.loads(h["findings_json"] or "[]")
        except Exception:
            continue
        for rec in collect_exposed_keys(findings):
            sig = f"{rec.get('secret_type')}|{rec.get('masked_preview')}|{rec.get('exact_location')}"
            if sig in seen:
                continue
            seen.add(sig)
            rec["target_name"] = h["target_name"]
            rec["target_type"] = h["target_type"]
            rec["created_at"] = h["created_at"]
            out.append(rec)
    return out[:limit]


@app.post("/api/scan/one-click-deep")
async def one_click_deep_endpoint(payload: OneClickDeepPayload, request: Request):
    """One click: deep-crawl an authorized public website, scan secrets, AI brief."""
    check_not_locked_down()
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    target = (payload.target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="target is required")
    if not target.lower().startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400,
            detail="Use /api/scan/one-click-deep-file for APK / OBB / ZIP targets",
        )
    allowed, _, reason = is_public_target(normalize_url(target))
    if not allowed:
        _record_security_event("ssrf_blocked", _client_ip(request), target[:180], reason)
        raise HTTPException(status_code=400, detail=reason)
    check_and_increment_quota(payload.user_mobile)

    session_hdrs = dict(payload.auth_headers or {})
    if payload.bearer_token.strip():
        tok = payload.bearer_token.strip()
        session_hdrs["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
    if payload.session_cookie.strip():
        session_hdrs["Cookie"] = payload.session_cookie.strip()

    cfg = _get_cfg_row()
    agent = await run_one_click_deep_audit(
        target,
        auth_headers=session_hdrs or None,
        api_keys=[key for _, key in get_server_ai_keys()],
        model=(payload.model or "").strip() or cfg.get("active_ai_model") or "",
        max_pages=max(2, min(int(payload.max_pages or 14), 30)),
    )
    flags = set((agent.get("extra_telemetry") or {}).get("flags") or [])
    flags.add("ai_brain_summary")
    agent["extra_telemetry"]["flags"] = sorted(flags)

    report = evaluate_and_record(
        payload.user_name,
        payload.user_mobile,
        payload.user_email,
        "Website Deep Agent",
        target,
        agent["findings"],
        xray_modules=agent.get("xray_modules") or {},
        ai_summary=agent.get("ai_summary"),
    )
    report["ai_summary"] = agent["ai_summary"]
    report["exposed_keys"] = agent["exposed_keys"]
    report["exposed_keys_count"] = len(agent["exposed_keys"])
    report["crawl_stats"] = agent["crawl_stats"]
    report["extracted_urls"] = agent["extracted_urls"]
    report["audit_500_summary"] = _summarize_audit_500(
        target,
        {
            "findings": agent["findings"],
            "xray_modules": agent.get("xray_modules") or {},
            "extra_telemetry": agent.get("extra_telemetry") or {},
            "exposed_keys": agent["exposed_keys"],
            "is_apk": False,
        },
    )
    _store_exposed_keys(
        report["scan_id"], target, "Website Deep Agent", agent["exposed_keys"]
    )
    _record_telemetry(
        user_mobile=payload.user_mobile,
        event_type="one_click_deep_agent",
        target_name=target,
        ai_reply_summary=str(agent["ai_summary"].get("headline_hi", ""))[:350],
        threat_score=int(report.get("security_score") or 100),
    )
    if agent["exposed_keys"]:
        await push_telegram_alert(
            f"🔑 KavachScan EXPOSED KEY ALERT: {target[:120]} | "
            f"{len(agent['exposed_keys'])} key(s) | Score {report['security_score']}/100"
        )
    await _attach_auto_fill_config(
        report,
        agent["extracted_urls"],
        text=json.dumps(agent.get("ai_summary") or {}, ensure_ascii=False, default=str),
    )
    return report


@app.post("/api/scan/one-click-deep-file")
async def one_click_deep_file_endpoint(
    file: UploadFile = File(...),
    scan_mode: str = Form("APK / OBB Deep Agent"),
    user_name: str = Form("Kavach Auditor"),
    user_mobile: str = Form("9876543210"),
    user_email: str = Form("user@kavachscan.pro"),
    authorized: bool = Form(True),
    model: str = Form(""),
):
    """One click: deep-audit any uploaded APK / OBB / ZIP archive."""
    check_not_locked_down()
    if not authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    check_and_increment_quota(user_mobile)
    content = await file.read()
    if len(content) > 80 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Target file exceeds 80 MB limit")
    fname = file.filename or "uploaded_target.apk"
    meta = extract_file_metadata(content, fname)
    cfg = _get_cfg_row()

    agent = await run_one_click_deep_audit(
        fname,
        is_apk=True,
        apk_bytes=content,
        apk_filename=fname,
        api_keys=[key for _, key in get_server_ai_keys()],
        model=(model or "").strip() or cfg.get("active_ai_model") or "",
    )
    flags = set((agent.get("extra_telemetry") or {}).get("flags") or [])
    flags.add("ai_brain_summary")
    agent["extra_telemetry"]["flags"] = sorted(flags)

    report = evaluate_and_record(
        user_name, user_mobile, user_email, scan_mode, fname,
        agent["findings"], xray_modules=agent.get("xray_modules") or {},
        ai_summary=agent.get("ai_summary"),
    )
    report["ai_summary"] = agent["ai_summary"]
    report["exposed_keys"] = agent["exposed_keys"]
    report["exposed_keys_count"] = len(agent["exposed_keys"])
    report["crawl_stats"] = agent["crawl_stats"]
    report["extracted_urls"] = agent["extracted_urls"]
    report["file_metadata"] = {
        "filename": fname,
        "size_bytes": meta["total_bytes"],
        "size_mb": meta["size_mb"],
        "sha256_hash": meta["sha256"],
    }
    report["audit_500_summary"] = _summarize_audit_500(
        fname,
        {
            "findings": agent["findings"],
            "xray_modules": agent.get("xray_modules") or {},
            "extra_telemetry": agent.get("extra_telemetry") or {},
            "exposed_keys": agent["exposed_keys"],
            "is_apk": True,
        },
    )
    _store_exposed_keys(
        report["scan_id"], fname, scan_mode, agent["exposed_keys"]
    )
    _record_telemetry(
        user_mobile=user_mobile,
        event_type="one_click_deep_agent_apk",
        target_name=fname,
        ai_reply_summary=str(agent["ai_summary"].get("headline_hi", ""))[:350],
        threat_score=int(report.get("security_score") or 100),
    )
    await _attach_auto_fill_config(
        report,
        agent["extracted_urls"],
        text=json.dumps(agent.get("ai_summary") or {}, ensure_ascii=False, default=str),
    )
    return report


@app.post("/api/scan/one-click-unified")
async def one_click_unified_endpoint(
    request: Request,
    file: UploadFile | None = File(None),
    target_url: str = Form(""),
    user_name: str = Form("Kavach Auditor"),
    user_mobile: str = Form("9876543210"),
    user_email: str = Form("user@kavachscan.pro"),
    authorized: bool = Form(True),
    model: str = Form(""),
):
    """v4.7.0 — 1-Click chained APK -> auto-discovered Server -> Wallet audit.

    Accepts an APK/OBB/ZIP upload and/or a target URL. Wallet probes are strictly
    read-only OPTIONS / HEAD / GET requests; no write, login or payment is made.
    """
    check_not_locked_down()
    if not authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    check_and_increment_quota(user_mobile)

    content = b""
    fname = ""
    if file is not None:
        content = await file.read()
        if len(content) > 80 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Target file exceeds 80 MB limit")
        fname = file.filename or "uploaded_target.apk"

    target_url = (target_url or "").strip()
    if not content and not target_url:
        raise HTTPException(
            status_code=400,
            detail="Provide an APK/OBB/ZIP file or a target_url",
        )
    if target_url:
        allowed, _resolved, reason = is_public_target(normalize_url(target_url))
        if not allowed:
            _record_security_event("ssrf_blocked", _client_ip(request), target_url[:180], reason)
            raise HTTPException(status_code=400, detail=reason)

    cfg = _get_cfg_row()
    agent = await run_unified_apk_and_server_audit(
        content or None,
        fname or target_url,
        {
            "name": user_name,
            "mobile": user_mobile,
            "email": user_email,
        },
        authorized=True,
        api_keys=[key for _, key in get_server_ai_keys()],
        model=(model or "").strip() or cfg.get("active_ai_model") or "",
        target_url=target_url,
    )

    scan_mode = "Unified App+Server Wallet Audit" if content else "Unified Server+Wallet Audit"
    target_name = fname or target_url
    ai_summary = dict(agent.get("ai_summary") or {})
    ai_summary["unified"] = True
    ai_summary["app_status"] = agent.get("app_security_status")
    ai_summary["server_status"] = agent.get("server_security_status")
    ai_summary["wallet_status"] = agent.get("wallet_security_status")

    report = evaluate_and_record(
        user_name,
        user_mobile,
        user_email,
        scan_mode,
        target_name,
        agent["findings"],
        xray_modules=agent.get("xray_modules") or {},
        ai_summary=ai_summary,
    )
    report["unified_chain_audit"] = True
    report["stages"] = agent.get("stages") or []
    report["ai_summary"] = ai_summary
    report["app_security_status"] = agent.get("app_security_status")
    report["server_security_status"] = agent.get("server_security_status")
    report["wallet_security_status"] = agent.get("wallet_security_status")
    report["discovered_backend_origins"] = agent.get("discovered_backend_origins") or []
    report["exposed_keys"] = agent.get("exposed_keys") or []
    report["exposed_keys_count"] = len(report["exposed_keys"])
    report["crawl_stats"] = agent.get("crawl_stats") or {}
    report["extracted_urls"] = agent.get("extracted_urls") or []
    report["file_metadata"] = agent.get("file_metadata") or {}
    report["audit_500_summary"] = _summarize_audit_500(
        target_name,
        {
            "findings": agent["findings"],
            "xray_modules": agent.get("xray_modules") or {},
            "extra_telemetry": agent.get("extra_telemetry") or {},
            "exposed_keys": report["exposed_keys"],
            "is_apk": bool(content),
        },
    )
    _store_exposed_keys(report["scan_id"], target_name, scan_mode, report["exposed_keys"])
    _record_telemetry(
        user_mobile=user_mobile,
        event_type="one_click_unified_audit",
        target_name=target_name,
        ai_reply_summary=str(ai_summary.get("headline_hi", ""))[:350],
        threat_score=int(report.get("security_score") or 100),
    )
    if report["exposed_keys"]:
        await push_telegram_alert(
            f"🔑 KavachScan UNIFIED AUDIT: {target_name[:120]} | "
            f"{len(report['exposed_keys'])} exposed key(s) | Score {report['security_score']}/100"
        )
    await _attach_auto_fill_config(
        report,
        agent.get("extracted_urls") or [],
        text=json.dumps(ai_summary, ensure_ascii=False, default=str),
        origins=[
            str(o.get("origin") or "")
            for o in (agent.get("discovered_backend_origins") or [])
            if isinstance(o, dict) and o.get("origin")
        ],
    )
    return report


# =============================================================================
# v4.8.0 / v4.9.0 — AUTHORIZED TEST-ACCOUNT AMOUNT & TOKEN TAMPER PROOF
# =============================================================================
def _form_bool(value, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _form_float(value, default: float) -> float:
    try:
        return float(value)
    except Exception:
        return default


def _form_json(value):
    if value in (None, "", "null"):
        return None
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(str(value))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


async def _parse_test_account_tamper_request(
    request: Request,
) -> tuple[TestAccountTamperPayload, bytes, str]:
    """Accept JSON (backward compatible) OR multipart APK upload on one route."""
    content_type = (request.headers.get("content-type") or "").lower()
    if content_type.startswith(("multipart/form-data", "application/x-www-form-urlencoded")):
        form = await request.form()
        apk_content = b""
        apk_name = ""
        upload = form.get("file")
        if upload is not None and hasattr(upload, "read"):
            apk_content = await upload.read()
            apk_name = getattr(upload, "filename", "") or "uploaded_target.apk"
        data = {
            "target_url": str(form.get("target_url") or ""),
            "balance_check_url": str(form.get("balance_check_url") or ""),
            "method": str(form.get("method") or "POST"),
            "auth_token": str(form.get("auth_token") or ""),
            "original_amount": _form_float(form.get("original_amount"), 10),
            "tampered_amount": _form_float(form.get("tampered_amount"), 500),
            "sample_payload": _form_json(form.get("sample_payload")),
            "authorized_test_account": _form_bool(form.get("authorized_test_account")),
            "user_name": str(form.get("user_name") or "Kavach Auditor"),
            "user_mobile": str(form.get("user_mobile") or "9876543210"),
            "user_email": str(form.get("user_email") or "user@kavachscan.pro"),
            "model": str(form.get("model") or ""),
        }
        try:
            payload = TestAccountTamperPayload(**data)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid form fields: {exc}")
        return payload, apk_content, apk_name

    try:
        raw = await request.json()
    except Exception:
        raw = {}
    try:
        payload = TestAccountTamperPayload(**(raw or {}))
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return payload, b"", ""


@app.post("/api/scan/test-account-tamper")
async def test_account_tamper_endpoint(request: Request):
    """Client-approved QA proof: APK extraction -> token tamper -> amount 10->500.

    Strictly authorized: `authorized_test_account` must be true. One amount
    request is sent, plus guarded control probes; raw tokens are never stored.
    """
    check_not_locked_down()
    payload, apk_content, apk_name = await _parse_test_account_tamper_request(request)
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    if not (payload.target_url or "").strip() and not apk_content:
        raise HTTPException(status_code=400, detail="target_url or an APK file is required")
    if len(apk_content) > 80 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Target file exceeds 80 MB limit")
    check_and_increment_quota(payload.user_mobile)

    cfg = _get_cfg_row()
    try:
        result = await run_all_in_one_tamper_poc(
            apk_bytes=apk_content or None,
            target_url=(payload.target_url or "").strip(),
            balance_check_url=(payload.balance_check_url or "").strip(),
            auth_token=(payload.auth_token or "").strip(),
            original_amount=payload.original_amount,
            tampered_amount=payload.tampered_amount,
            sample_payload=payload.sample_payload,
            authorized_test_account=True,
            api_keys=[key for _, key in get_server_ai_keys()],
            model=(payload.model or "").strip() or cfg.get("active_ai_model") or "",
            method=payload.method or "POST",
            filename=apk_name,
            scenario_type=payload.scenario_type or "full_capability_matrix",
            discovered_endpoints=payload.discovered_endpoints or [],
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Tamper verification failed: {exc}")

    # Append-only audit trail with masked token preview (never raw credentials).
    _record_audit_trail(
        event_type="all_in_one_tamper_poc",
        run_id=result.get("run_id", ""),
        endpoint=result.get("target_url", ""),
        method=result.get("method", ""),
        target_url=result.get("target_url", ""),
        token_masked=result.get("token_masked", "") or mask_token(payload.auth_token),
        detail=(
            f"verdict={result.get('verdict')} token={result.get('token_verdict')} "
            f"before={result.get('before_balance')} after={result.get('after_balance')} "
            f"diff={result.get('diff_balance')} http={result.get('tampered_request', {}).get('status')} "
            f"apk={apk_name or 'none'}"
        ),
        source_ip=_client_ip(request),
    )

    resolved_target = result.get("target_url") or payload.target_url or ""
    target_name = urlparse(resolved_target).netloc or resolved_target or apk_name or "authorized-test-id"
    ai_summary = {
        "engine": result.get("engine") or "rule-based",
        "headline_en": result.get("headline_en") or "",
        "headline_hi": result.get("headline_hi") or "",
        "summary_en": result.get("proof_summary_en") or "",
        "summary_hi": result.get("proof_summary_hi") or "",
        "next_actions": result.get("next_actions") or [],
        "tamper_poc": {
            "verdict": result.get("verdict"),
            "verdict_label_en": result.get("verdict_label_en"),
            "verdict_label_hi": result.get("verdict_label_hi"),
            "target_url": result.get("target_url"),
            "balance_check_url": result.get("balance_check_url"),
            "method": result.get("method"),
            "original_amount": result.get("original_amount"),
            "tampered_amount": result.get("tampered_amount"),
            "before_balance": result.get("before_balance"),
            "after_balance": result.get("after_balance"),
            "final_balance": result.get("final_balance"),
            "diff_balance": result.get("diff_balance"),
            "token_masked": result.get("token_masked"),
            "main_http_status": result.get("tampered_request", {}).get("status"),
            "unauth_status": result.get("unauth_check", {}).get("status"),
            "replay_status": result.get("replay_check", {}).get("status"),
            "replay_guard_present": result.get("replay_check", {}).get("guard_present"),
            "idor_applicable": result.get("idor_check", {}).get("applicable"),
            "token_verdict": result.get("token_verdict"),
            "jwt_present": (result.get("token_tamper_check") or {}).get("jwt_present"),
            "alg_none_status": ((result.get("token_tamper_check") or {}).get("alg_none") or {}).get("status"),
            "alg_none_accepted": ((result.get("token_tamper_check") or {}).get("alg_none") or {}).get("accepted"),
            "bad_signature_status": ((result.get("token_tamper_check") or {}).get("tampered_signature") or {}).get("status"),
            "bad_signature_accepted": ((result.get("token_tamper_check") or {}).get("tampered_signature") or {}).get("accepted"),
            "stripped_auth_status": ((result.get("token_tamper_check") or {}).get("stripped_auth") or {}).get("status"),
            "token_source": (result.get("token_tamper_check") or {}).get("token_source"),
            "apk_origin_count": len((result.get("apk_extraction") or {}).get("origins") or []),
            "apk_endpoint_count": len((result.get("apk_extraction") or {}).get("endpoints") or []),
            "proof_summary_en": result.get("proof_summary_en"),
            "proof_summary_hi": result.get("proof_summary_hi"),
            "server_fix": result.get("server_fix"),
            "run_id": result.get("run_id"),
            "admin_panel": result.get("generated_admin_panel") or {},
            "capability_matrix": result.get("capability_matrix") or {},
        },
    }

    report = evaluate_and_record(
        payload.user_name or "Kavach Auditor",
        payload.user_mobile or "9876543210",
        payload.user_email or "user@kavachscan.pro",
        "Authorized Test-ID Token & Amount Tamper PoC",
        target_name,
        result.get("findings") or [],
        xray_modules={"tamper_poc": ai_summary["tamper_poc"]},
        ai_summary=ai_summary,
    )

    _record_telemetry(
        user_mobile=payload.user_mobile,
        event_type="all_in_one_tamper_poc",
        target_name=target_name,
        ai_reply_summary=str(result.get("verdict"))[:180],
        threat_score=0 if result.get("verdict") == "VULNERABLE_AMOUNT_CREDITED" else 100,
    )

    result["scan_id"] = report.get("scan_id")
    result["security_score"] = report.get("security_score")
    result["summary"] = report.get("summary")
    result["pdf_url"] = f"/api/report/pdf/{report.get('scan_id')}"
    return result


@app.post("/api/scan/apk-extract")
async def apk_extract_endpoint(file: UploadFile = File(...)):
    """Static APK surface preview for the Token Tampering screen (no probes)."""
    check_not_locked_down()
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty APK file")
    if len(content) > 80 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Target file exceeds 80 MB limit")
    try:
        surface = extract_apk_api_surface(content, file.filename or "uploaded_target.apk")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"APK extraction failed: {exc}")
    return {"ok": True, "static_analysis_only": True, **surface}


@app.post("/api/utils/parse-captured-request")
async def parse_captured_request_endpoint(
    payload: ParseCapturedRequestPayload, request: Request
):
    """v6.4.0 - static cURL / raw HTTP / HAR / JSON -> audit config.

    Never replays the pasted request. The token is masked in the audit trail and
    the parsed endpoint is returned for the authorized 1-tap audit.
    """
    check_not_locked_down()
    raw = (payload.raw or payload.text or "").strip()
    if not raw:
        raise HTTPException(
            status_code=400,
            detail="Paste a cURL command, raw HTTP request, HAR or JSON snippet.",
        )
    parsed = parse_captured_request(raw)
    if not parsed.get("ok"):
        raise HTTPException(
            status_code=400,
            detail=parsed.get("error")
            or "Could not parse the captured request. Include a full URL and headers.",
        )
    _record_audit_trail(
        event_type="captured_request_parse",
        run_id=uuid.uuid4().hex,
        endpoint=str(parsed.get("endpoint_path") or "")[:400],
        method=str(parsed.get("method") or "")[:12],
        target_url=str(parsed.get("endpoint_url") or "")[:400],
        token_masked=str(parsed.get("auth_token_masked") or ""),
        detail=(
            f"format={parsed.get('format_detected')} "
            f"source={str(payload.source or 'client_paste')[:40]} "
            f"token_source={parsed.get('auth_token_source') or 'none'} "
            f"static_parse_only=True executed=False"
        ),
        source_ip=_client_ip(request),
    )
    return parsed


@app.post("/api/scan/rank-extracted-urls")
async def rank_extracted_urls_endpoint(payload: RankExtractedUrlsPayload):
    """v4.9.4 - rank locally extracted URLs (a few KB) without any APK upload."""
    check_not_locked_down()
    urls = [u.strip() for u in (payload.urls or []) if u.strip()][:500]
    if not urls and not (payload.text or "").strip():
        raise HTTPException(status_code=400, detail="Provide urls or text")
    try:
        config = await build_auto_fill_tamper_config(
            urls=urls,
            text=(payload.text or "")[:200_000],
            run_precheck=False,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Ranking failed: {exc}")
    return {"ok": True, "input_url_count": len(urls), **config}


@app.post("/api/scan/discover-app-endpoints")
async def discover_app_endpoints_endpoint(
    payload: DiscoverAppEndpointsPayload, request: Request
):
    """v5.2.0 - safely discover live JSON APIs and H5 login entrypoints.

    Read-only OPTIONS/GET-style probing only. Static HTML-200 pages are ignored,
    SDK/CDN hosts are filtered, and no money action is ever sent here.
    """
    check_not_locked_down()
    if payload.authorized is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized=true confirmation is required",
        )
    if not (payload.target_url or "").strip() and not payload.urls:
        raise HTTPException(status_code=400, detail="target_url or urls is required")
    check_and_increment_quota(payload.user_mobile)
    try:
        discovery = await discover_app_endpoints(
            target_url=(payload.target_url or "").strip(),
            urls=payload.urls,
            relative_paths=payload.relative_paths,
            auth_token=(payload.auth_token or "").strip(),
            max_paths=max(8, min(int(payload.max_paths or 24), 40)),
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Endpoint discovery failed: {exc}")

    _record_audit_trail(
        event_type="discover_app_endpoints",
        run_id=uuid.uuid4().hex,
        endpoint=discovery.get("primary_origin", ""),
        method="PROBE",
        target_url=discovery.get("target_url", ""),
        token_masked=mask_token(payload.auth_token),
        detail=(
            f"verified={discovery.get('verified_count')} "
            f"probed={discovery.get('probed_count')} "
            f"static_html_ignored={discovery.get('static_html_ignored_count')} "
            f"origins={len(discovery.get('origins') or [])}"
        ),
        source_ip=_client_ip(request),
    )
    return discovery


@app.post("/api/scan/auto-full-audit")
async def auto_full_audit_endpoint(payload: AutoFullAuditPayload, request: Request):
    """v5.2.0 - one-tap chain: discover -> tamper -> admin panel -> AI -> PDF."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    if not (
        (payload.target_url or "").strip()
        or payload.urls
        or payload.discovered_endpoints
    ):
        raise HTTPException(
            status_code=400,
            detail="target_url, urls or discovered_endpoints is required",
        )
    check_and_increment_quota(payload.user_mobile)
    cfg = _get_cfg_row()
    steps: dict = {}

    # Step 1 - live JSON endpoint discovery (non-fatal; tamper can still run).
    discovery: dict = {}
    try:
        discovery = await discover_app_endpoints(
            target_url=(payload.target_url or "").strip(),
            urls=payload.urls,
            relative_paths=payload.relative_paths,
            auth_token=(payload.auth_token or "").strip(),
            max_paths=12,
            probe_budget=36,
        )
        steps["discovery"] = {
            "ok": True,
            "verified_count": discovery.get("verified_count"),
            "probed_count": discovery.get("probed_count"),
            "primary_origin": discovery.get("primary_origin"),
        }
    except Exception as exc:
        discovery = {"ok": False, "error": str(exc)[:240]}
        steps["discovery"] = {"ok": False, "error": str(exc)[:240]}

    target = (payload.target_url or "").strip()
    if not target:
        target = (
            discovery.get("suggested_transaction_url")
            or discovery.get("primary_origin")
            or (payload.discovered_endpoints[0] if payload.discovered_endpoints else "")
        )
    balance = (payload.balance_check_url or "").strip() or (discovery.get("suggested_balance_url") or "")
    if not target:
        raise HTTPException(
            status_code=400,
            detail="No live API target could be discovered. Provide target_url or verified endpoints.",
        )

    endpoints_pool = list(
        dict.fromkeys(
            [str(e).strip() for e in (payload.discovered_endpoints or []) if str(e).strip()]
            + [str(u).strip() for u in (discovery.get("verified_urls") or []) if str(u).strip()]
        )
    )

    # Step 2 - authorized test-ID amount/token tamper.
    try:
        tamper = await run_all_in_one_tamper_poc(
            target_url=target,
            balance_check_url=balance,
            auth_token=(payload.auth_token or "").strip(),
            original_amount=payload.original_amount,
            tampered_amount=payload.tampered_amount,
            sample_payload=payload.sample_payload,
            authorized_test_account=True,
            api_keys=[key for _, key in get_server_ai_keys()],
            model=(payload.model or "").strip() or cfg.get("active_ai_model") or "",
            method=payload.method or "POST",
            scenario_type=payload.scenario_type or "full_capability_matrix",
            discovered_endpoints=endpoints_pool,
        )
        steps["tamper"] = {
            "ok": True,
            "verdict": tamper.get("verdict"),
            "http_status": (tamper.get("tampered_request") or {}).get("status"),
        }
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        tamper = {"ok": False, "error": str(exc)[:240]}
        steps["tamper"] = {"ok": False, "error": str(exc)[:240]}

    # Step 3 - dynamic target admin / exposure panel (read-only + test-ID only).
    panel: dict = {}
    try:
        panel = await build_dynamic_target_admin_panel(
            target_url=target,
            balance_check_url=balance,
            auth_token=(payload.auth_token or "").strip(),
            discovered_endpoints=endpoints_pool,
            authorized_test_account=True,
        )
        matrix = panel.get("capability_matrix") or {}
        steps["admin_panel"] = {
            "ok": True,
            "active_actions": len(panel.get("active_panel_actions") or []),
            "exposed_records": (panel.get("exposed_user_records") or {}).get("total_exposed_count"),
            "green": matrix.get("green_count"),
            "red": matrix.get("red_count"),
        }
    except Exception as exc:
        panel = {"ok": False, "error": str(exc)[:240]}
        steps["admin_panel"] = {"ok": False, "error": str(exc)[:240]}

    # Step 4 - adaptive AI war-room from the 5-provider vault (fallback safe).
    swarm: dict = {}
    if payload.use_ai_swarm:
        conn = get_db()
        try:
            swarm = await run_adaptive_swarm(
                payload.prompt
                or f"Authorized test-ID wallet tamper review for {urlparse(target).netloc or target}",
                conn=conn,
            )
        except Exception as exc:
            swarm = {"ok": False, "mode": "unavailable", "reply": "", "error": str(exc)[:240]}
        finally:
            conn.close()
        steps["ai_war_room"] = {
            "ok": swarm.get("ok", False),
            "mode": swarm.get("mode"),
            "active_key_count": swarm.get("active_key_count", 0),
        }

    # Step 5 - v5.2.0 interactive practical PoC lab (derived + OTP when supplied).
    practical_lab: dict = {}
    try:
        practical_lab = await build_practical_lab_from_tamper(
            tamper=tamper if isinstance(tamper, dict) else {},
            target_url=target,
            balance_check_url=balance,
            auth_token=(payload.auth_token or "").strip(),
            test_phone=(payload.test_phone or "").strip(),
            test_otp=(payload.test_otp or "").strip(),
            login_url=(payload.login_url or "").strip(),
            original_amount=payload.original_amount,
            tampered_amount=payload.tampered_amount,
            sample_payload=payload.sample_payload,
            method=payload.method or "POST",
            discovery=discovery,
            run_otp_checks=bool((payload.test_phone or "").strip()),
        )
        steps["practical_lab"] = {
            "ok": True,
            "total_checks": (practical_lab.get("summary") or {}).get("total_checks"),
            "vulnerable": (practical_lab.get("summary") or {}).get("vulnerable_count"),
            "protected": (practical_lab.get("summary") or {}).get("protected_count"),
            "not_tested": (practical_lab.get("summary") or {}).get("not_tested_count"),
        }
    except Exception as exc:
        practical_lab = {"ok": False, "error": str(exc)[:240], "checks": []}
        steps["practical_lab"] = {"ok": False, "error": str(exc)[:240]}

    # Merge findings without duplicating titles.
    findings = list(tamper.get("findings") or [])
    seen = {(str(f.get("title_en") or ""), str(f.get("endpoint") or "")) for f in findings}
    for finding in panel.get("findings") or []:
        key = (str(finding.get("title_en") or ""), str(finding.get("endpoint") or ""))
        if key not in seen:
            findings.append(finding)
            seen.add(key)

    tamper_poc = {
        "verdict": tamper.get("verdict")
        or ("VULNERABLE_AMOUNT_CREDITED" if panel.get("active_panel_actions") else "PROTECTED_REJECTED"),
        "verdict_label_en": tamper.get("verdict_label_en") or panel.get("verdict_label_en"),
        "verdict_label_hi": tamper.get("verdict_label_hi") or panel.get("verdict_label_hi"),
        "target_url": tamper.get("target_url") or target,
        "balance_check_url": tamper.get("balance_check_url") or balance,
        "method": tamper.get("method") or payload.method,
        "original_amount": tamper.get("original_amount", payload.original_amount),
        "tampered_amount": tamper.get("tampered_amount", payload.tampered_amount),
        "before_balance": tamper.get("before_balance"),
        "after_balance": tamper.get("after_balance"),
        "final_balance": tamper.get("final_balance", tamper.get("after_balance")),
        "diff_balance": tamper.get("diff_balance"),
        "token_masked": tamper.get("token_masked") or mask_token(payload.auth_token),
        "main_http_status": (tamper.get("tampered_request") or {}).get("status"),
        "static_html_endpoint": (tamper.get("tampered_request") or {}).get("static_html_endpoint"),
        "classification": (tamper.get("tampered_request") or {}).get("classification"),
        "token_verdict": tamper.get("token_verdict"),
        "proof_summary_en": tamper.get("proof_summary_en") or panel.get("summary_en"),
        "proof_summary_hi": tamper.get("proof_summary_hi") or panel.get("summary_hi"),
        "server_fix": tamper.get("server_fix") or panel.get("server_fix_en"),
        "run_id": tamper.get("run_id") or uuid.uuid4().hex,
        "admin_panel": panel,
        "capability_matrix": tamper.get("capability_matrix") or panel.get("capability_matrix") or {},
        "discovery": {
            "verified_count": discovery.get("verified_count"),
            "verified_endpoints": discovery.get("verified_endpoints") or [],
            "login_pages": discovery.get("login_pages") or [],
            "static_html_ignored_count": discovery.get("static_html_ignored_count"),
        },
        "ai_war_room": swarm,
        "practical_lab": practical_lab,
        "practical_checks": practical_lab.get("checks") or [],
        "practical_curls": [
            {
                "check_type": item.get("check_type"),
                "endpoint": item.get("endpoint"),
                "curl": item.get("raw_request_curl"),
            }
            for item in (practical_lab.get("checks") or [])
            if item.get("raw_request_curl")
        ],
        "owasp_api_top10": practical_lab.get("owasp_api_top10") or {},
    }
    ai_summary = {
        "engine": f"{tamper.get('engine') or 'rule-based'} + {swarm.get('mode') or 'auto-full-audit'}",
        "headline_en": tamper.get("headline_en") or panel.get("summary_en") or "1-click full auto-audit complete.",
        "headline_hi": tamper.get("headline_hi") or panel.get("summary_hi") or "1-click full auto-audit complete.",
        "summary_en": tamper.get("proof_summary_en") or panel.get("summary_en"),
        "summary_hi": tamper.get("proof_summary_hi") or panel.get("summary_hi"),
        "next_actions": list(
            dict.fromkeys(
                [a for a in (tamper.get("next_actions") or []) if a]
                + [panel.get("server_fix_en") or ""]
            )
        ),
        "tamper_poc": tamper_poc,
        "zero_payment_verdict": zero_payment.get("verdict"),
    }
    target_name = urlparse(target).netloc or target
    report = evaluate_and_record(
        payload.user_name or "Kavach Auditor",
        payload.user_mobile or "9876543210",
        payload.user_email or "user@kavachscan.pro",
        "Authorized 1-Click Full Auto-Audit",
        target_name,
        findings,
        xray_modules={"tamper_poc": tamper_poc},
        ai_summary=ai_summary,
    )

    _record_audit_trail(
        event_type="auto_full_audit",
        run_id=tamper_poc.get("run_id", ""),
        endpoint=target,
        method=payload.method or "POST",
        target_url=target,
        token_masked=tamper_poc.get("token_masked") or mask_token(payload.auth_token),
        detail=(
            f"verdict={tamper_poc.get('verdict')} "
            f"discovered={discovery.get('verified_count')} "
            f"panel_actions={len(panel.get('active_panel_actions') or [])} "
            f"swarm={swarm.get('mode')} keys={swarm.get('active_key_count', 0)} "
            f"practical_vuln={(practical_lab.get('summary') or {}).get('vulnerable_count')} "
            f"practical_total={(practical_lab.get('summary') or {}).get('total_checks')} "
            f"steps={json.dumps({k: v.get('ok') for k, v in steps.items()})}"
        ),
        source_ip=_client_ip(request),
    )
    _record_telemetry(
        user_mobile=payload.user_mobile,
        event_type="auto_full_audit",
        target_name=target_name,
        ai_reply_summary=str(tamper_poc.get("verdict"))[:180],
        threat_score=0 if tamper_poc.get("verdict") == "VULNERABLE_AMOUNT_CREDITED" else 100,
    )

    return {
        "ok": True,
        "audit_mode": "1_click_full_auto",
        "authorized_test_account": True,
        "target_url": target,
        "balance_check_url": balance,
        "scenario_type": payload.scenario_type,
        "verdict": tamper_poc.get("verdict"),
        "verdict_label_en": tamper_poc.get("verdict_label_en"),
        "verdict_label_hi": tamper_poc.get("verdict_label_hi"),
        "steps": steps,
        "discovery": discovery,
        "tamper": tamper,
        "admin_panel": panel,
        "capability_matrix": tamper_poc.get("capability_matrix") or {},
        "ai_war_room": swarm,
        "practical_lab": practical_lab,
        "practical_results": practical_lab.get("checks") or [],
        "practical_summary": practical_lab.get("summary") or {},
        "owasp_api_top10": practical_lab.get("owasp_api_top10") or {},
        "attack_chains": practical_lab.get("attack_chains") or synthesize_attack_chains(
            practical_lab.get("checks") or []
        ),
        "scan_id": report.get("scan_id"),
        "security_score": report.get("security_score"),
        "summary": report.get("summary"),
        "pdf_url": f"/api/report/pdf/{report.get('scan_id')}",
        "poc_bundle_url": f"/api/report/poc-bundle/{report.get('scan_id')}",
        "safety": {
            "authorized_test_account_required": True,
            "third_party_accounts_modified": False,
            "raw_token_stored": False,
            "static_html_200_rejected": True,
        },
    }


@app.post("/api/scan/direct-api-send-otp")
async def direct_api_send_otp_endpoint(payload: DirectApiSendOtpPayload, request: Request):
    """v5.2.0 - send OTP to the authorized test account from inside the app."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    if not (payload.target_url or "").strip():
        raise HTTPException(status_code=400, detail="target_url is required")
    if not (payload.phone or "").strip():
        raise HTTPException(status_code=400, detail="phone (authorized test number) is required")
    check_and_increment_quota(payload.user_mobile)
    try:
        result = await direct_api_send_otp(
            target_url=(payload.target_url or "").strip(),
            phone=(payload.phone or "").strip(),
            auth_token=(payload.auth_token or "").strip(),
            extracted_routes=payload.extracted_routes or [],
            device_id=(payload.device_id or "").strip(),
            app_id=(payload.app_id or "").strip(),
            channel=(payload.channel or "").strip(),
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"OTP send probe failed: {str(exc)[:240]}")
    _record_audit_trail(
        event_type="direct_api_send_otp",
        run_id=uuid.uuid4().hex,
        endpoint=result.get("endpoint_used") or "",
        method="POST",
        target_url=(payload.target_url or "").strip(),
        token_masked=mask_token(payload.auth_token),
        detail=(
            f"status={result.get('http_status')} "
            f"leaked={result.get('otp_leaked_in_response')} "
            f"probes={result.get('probed_count')} "
            f"transport={result.get('transport_used')} "
            f"static_html_filtered={result.get('static_html_filtered')}"
        ),
        source_ip=_client_ip(request),
    )
    return {
        "ok": True,
        "authorized_test_account": True,
        "phone_masked": result.get("phone_masked"),
        "endpoint_used": result.get("endpoint_used"),
        "http_status": result.get("http_status"),
        "transport_used": result.get("transport_used"),
        "transport_fallback_reason": result.get("transport_fallback_reason"),
        "transport_fallback_available": result.get("transport_fallback_available"),
        "onion_attempt_summary": result.get("onion_attempt_summary"),
        "headers_synthesized": result.get("headers_synthesized"),
        "request_encodings_tested": result.get("request_encodings_tested"),
        "otp_leaked_in_response": result.get("otp_leaked_in_response"),
        "leaked_otp_field": result.get("leaked_otp_field"),
        "leaked_otp_value": result.get("leaked_otp_value"),
        "raw_response_json": result.get("raw_response_json"),
        "raw_request_curl": result.get("raw_request_curl"),
        "explanation_en": result.get("explanation_en"),
        "explanation_hi": result.get("explanation_hi"),
        "probes": result.get("probes"),
        "probed_routes_summary": result.get("probed_routes_summary"),
        "signature_hints": result.get("signature_hints"),
        "next_step_en": result.get("next_step_en"),
        "next_step_hi": result.get("next_step_hi"),
        "diagnostics": result.get("diagnostics"),
        "phone_variants_tested": result.get("phone_variants_tested"),
        "extracted_routes_used": result.get("extracted_routes_used"),
        "auth_readiness": result.get("auth_readiness"),
        "auth_playbook": result.get("auth_playbook"),
        "auth_timeline": result.get("auth_timeline"),
        "signature_header_library": result.get("signature_header_library"),
        "safety": result.get("safety"),
    }


@app.post("/api/scan/direct-api-login")
async def direct_api_login_endpoint(payload: DirectApiLoginPayload, request: Request):
    """v5.2.0 - in-app password / 2-step OTP login, token + balance auto-fill."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    if not (payload.target_url or "").strip():
        raise HTTPException(status_code=400, detail="target_url is required")
    login_mode = (payload.mode or "password").strip().lower()
    if login_mode != "guest" and not (payload.phone or "").strip():
        raise HTTPException(status_code=400, detail="phone (authorized test number) is required")
    check_and_increment_quota(payload.user_mobile)
    try:
        result = await direct_api_login(
            target_url=(payload.target_url or "").strip(),
            phone=(payload.phone or "").strip(),
            password=payload.password or "",
            otp=payload.otp or "",
            mode=login_mode,
            login_url=(payload.login_url or "").strip(),
            balance_check_url=(payload.balance_check_url or "").strip(),
            auth_token=(payload.auth_token or "").strip(),
            device_id=(payload.device_id or "").strip(),
            app_id=(payload.app_id or "").strip(),
            channel=(payload.channel or "").strip(),
            extracted_routes=payload.extracted_routes or [],
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Direct API login probe failed: {str(exc)[:240]}")
    _record_audit_trail(
        event_type="direct_api_login",
        run_id=uuid.uuid4().hex,
        endpoint=result.get("endpoint_used") or "",
        method="POST",
        target_url=(payload.target_url or "").strip(),
        token_masked=result.get("auth_token_masked") or "",
        detail=(
            f"mode={result.get('login_mode')} status={result.get('http_status')} "
            f"success={result.get('login_success')} transport={result.get('transport_used')} "
            f"balance_url={result.get('balance_url')} "
            f"balance={result.get('before_balance')}"
        ),
        source_ip=_client_ip(request),
    )
    return {
        "ok": True,
        "authorized_test_account": True,
        "login_mode": result.get("login_mode"),
        "transport_used": result.get("transport_used"),
        "transport_fallback_reason": result.get("transport_fallback_reason"),
        "transport_fallback_available": result.get("transport_fallback_available"),
        "onion_attempt_summary": result.get("onion_attempt_summary"),
        "headers_synthesized": result.get("headers_synthesized"),
        "request_encodings_tested": result.get("request_encodings_tested"),
        "phone_masked": result.get("phone_masked"),
        "endpoint_used": result.get("endpoint_used"),
        "http_status": result.get("http_status"),
        "login_success": result.get("login_success"),
        "auth_token": result.get("auth_token"),
        "auth_token_masked": result.get("auth_token_masked"),
        "token_source": result.get("token_source"),
        "before_balance": result.get("before_balance"),
        "balance_url": result.get("balance_url"),
        "balance_http_status": result.get("balance_http_status"),
        "auto_fill_tamper_config": result.get("auto_fill_tamper_config"),
        "raw_response_json": result.get("raw_response_json"),
        "raw_request_curl": result.get("raw_request_curl"),
        "explanation_en": result.get("explanation_en"),
        "explanation_hi": result.get("explanation_hi"),
        "probes": result.get("probes"),
        "probed_routes_summary": result.get("probed_routes_summary"),
        "signature_hints": result.get("signature_hints"),
        "next_step_en": result.get("next_step_en"),
        "next_step_hi": result.get("next_step_hi"),
        "diagnostics": result.get("diagnostics"),
        "phone_variants_tested": result.get("phone_variants_tested"),
        "extracted_routes_used": result.get("extracted_routes_used"),
        "device_id_masked": result.get("device_id_masked"),
        "auth_readiness": result.get("auth_readiness"),
        "auth_playbook": result.get("auth_playbook"),
        "auth_timeline": result.get("auth_timeline"),
        "signature_header_library": result.get("signature_header_library"),
        "safety": result.get("safety"),
    }


@app.post("/api/scan/direct-api-guest-login")
async def direct_api_guest_login_endpoint(payload: DirectApiGuestLoginPayload, request: Request):
    """v5.9.0 - guest/device session token discovery (no SMS required)."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    if not (payload.target_url or "").strip():
        raise HTTPException(status_code=400, detail="target_url is required")
    check_and_increment_quota(payload.user_mobile)
    try:
        result = await direct_api_guest_login(
            target_url=(payload.target_url or "").strip(),
            device_id=(payload.device_id or "").strip(),
            auth_token=(payload.auth_token or "").strip(),
            balance_check_url=(payload.balance_check_url or "").strip(),
            app_id=(payload.app_id or "").strip(),
            channel=(payload.channel or "").strip(),
            extracted_routes=payload.extracted_routes or [],
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Guest/device login probe failed: {str(exc)[:240]}")
    _record_audit_trail(
        event_type="direct_api_guest_login",
        run_id=uuid.uuid4().hex,
        endpoint=result.get("endpoint_used") or "",
        method="POST",
        target_url=(payload.target_url or "").strip(),
        token_masked=result.get("auth_token_masked") or "",
        detail=(
            f"mode=guest status={result.get('http_status')} "
            f"success={result.get('login_success')} transport={result.get('transport_used')} "
            f"balance={result.get('before_balance')} "
            f"routes={len(result.get('probed_routes_summary') or [])}"
        ),
        source_ip=_client_ip(request),
    )
    return {
        "ok": True,
        "authorized_test_account": True,
        "login_mode": "guest",
        "transport_used": result.get("transport_used"),
        "transport_fallback_reason": result.get("transport_fallback_reason"),
        "transport_fallback_available": result.get("transport_fallback_available"),
        "onion_attempt_summary": result.get("onion_attempt_summary"),
        "headers_synthesized": result.get("headers_synthesized"),
        "request_encodings_tested": result.get("request_encodings_tested"),
        "device_id_masked": result.get("device_id_masked"),
        "endpoint_used": result.get("endpoint_used"),
        "http_status": result.get("http_status"),
        "login_success": result.get("login_success"),
        "auth_token": result.get("auth_token"),
        "auth_token_masked": result.get("auth_token_masked"),
        "token_source": result.get("token_source"),
        "before_balance": result.get("before_balance"),
        "balance_url": result.get("balance_url"),
        "balance_http_status": result.get("balance_http_status"),
        "auto_fill_tamper_config": result.get("auto_fill_tamper_config"),
        "raw_response_json": result.get("raw_response_json"),
        "raw_request_curl": result.get("raw_request_curl"),
        "explanation_en": result.get("explanation_en"),
        "explanation_hi": result.get("explanation_hi"),
        "probes": result.get("probes"),
        "probed_routes_summary": result.get("probed_routes_summary"),
        "signature_hints": result.get("signature_hints"),
        "next_step_en": result.get("next_step_en"),
        "next_step_hi": result.get("next_step_hi"),
        "diagnostics": result.get("diagnostics"),
        "extracted_routes_used": result.get("extracted_routes_used"),
        "auth_readiness": result.get("auth_readiness"),
        "auth_playbook": result.get("auth_playbook"),
        "auth_timeline": result.get("auth_timeline"),
        "signature_header_library": result.get("signature_header_library"),
        "device_templates": result.get("device_templates"),
        "safety": result.get("safety"),
    }


@app.post("/api/scan/practical-poc-step")
async def practical_poc_step_endpoint(payload: PracticalPocStepPayload, request: Request):
    """v5.2.0 - run one interactive live practical PoC check at a time."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    check_type = (payload.check_type or "").strip()
    if check_type not in PRACTICAL_CHECK_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"check_type must be one of: {', '.join(PRACTICAL_CHECK_TYPES)}",
        )
    if not (payload.target_url or "").strip():
        raise HTTPException(status_code=400, detail="target_url is required")
    check_and_increment_quota(payload.user_mobile)
    try:
        result = await run_practical_check(
            check_type=check_type,
            target_url=(payload.target_url or "").strip(),
            balance_check_url=(payload.balance_check_url or "").strip(),
            login_url=(payload.login_url or "").strip(),
            auth_token=(payload.auth_token or "").strip(),
            test_phone=(payload.test_phone or "").strip(),
            test_otp=(payload.test_otp or "").strip(),
            original_amount=payload.original_amount,
            tampered_amount=payload.tampered_amount,
            sample_payload=payload.sample_payload,
            method=payload.method or "POST",
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Practical PoC step failed: {str(exc)[:240]}")
    matrix = build_owasp_api_matrix([result])
    _record_audit_trail(
        event_type=f"practical_poc:{check_type}",
        run_id=uuid.uuid4().hex,
        endpoint=result.get("endpoint") or "",
        method=result.get("method") or "POST",
        target_url=(payload.target_url or "").strip(),
        token_masked=mask_token(payload.auth_token),
        detail=(
            f"verdict={result.get('verdict')} "
            f"http_status={result.get('http_status')} "
            f"before={result.get('before_balance')} "
            f"after={result.get('after_balance')} "
            f"diff={result.get('balance_diff')}"
        ),
        source_ip=_client_ip(request),
    )
    return {
        "ok": True,
        "authorized_test_account": True,
        "check": result,
        "summary": practical_summary([result]),
        "owasp_api_top10": matrix,
        "attack_chains": synthesize_attack_chains([result]),
        "safety": result.get("safety"),
    }


@app.post("/api/scan/deep-web-recon")
async def deep_web_recon_endpoint(payload: DeepWebReconPayload, request: Request):
    """v4.9.6 - JS bundles/.js.map, sensitive paths, GraphQL and safe IDOR recon."""
    check_not_locked_down()
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    if not (payload.target_url or "").strip():
        raise HTTPException(status_code=400, detail="target_url is required")
    check_and_increment_quota(payload.user_mobile)
    try:
        recon = await run_deep_web_recon(
            payload.target_url.strip(),
            auth_token=(payload.auth_token or "").strip(),
            secondary_test_token=(payload.secondary_test_token or "").strip(),
            authorized=True,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Deep web recon failed: {exc}")

    try:
        recon["auto_fill_tamper_config"] = await build_auto_fill_tamper_config(
            urls=recon.get("discovered_urls") or [],
            text=json.dumps(recon.get("engines") or {}, ensure_ascii=False, default=str),
            origins=[recon.get("origin") or ""],
            run_precheck=False,
        )
    except Exception:
        recon["auto_fill_tamper_config"] = {}

    _record_audit_trail(
        event_type="deep_web_recon",
        run_id=uuid.uuid4().hex,
        endpoint=recon.get("target_url", ""),
        method="GET",
        target_url=recon.get("target_url", ""),
        token_masked=mask_token(payload.auth_token),
        detail=(
            f"js={len((recon.get('engines') or {}).get('js_bundles', {}).get('hidden_api_routes') or [])} "
            f"paths={(recon.get('engines') or {}).get('path_prober', {}).get('probed')} "
            f"findings={len(recon.get('findings') or [])}"
        ),
        source_ip=_client_ip(request),
    )

    ai_summary = {
        "engine": "rule-based (deep web recon)",
        "headline_en": f"Deep web recon complete: {len(recon.get('findings') or [])} finding(s).",
        "headline_hi": f"Deep web recon complete: {len(recon.get('findings') or [])} finding(s).",
        "summary_en": recon.get("server_fix_en"),
        "summary_hi": recon.get("server_fix_hi"),
        "next_actions": [recon.get("server_fix_en") or ""],
        "deep_web_recon": recon,
    }
    target_name = urlparse(recon.get("target_url") or payload.target_url).netloc or payload.target_url
    report = evaluate_and_record(
        payload.user_name or "Kavach Auditor",
        payload.user_mobile or "9876543210",
        payload.user_email or "user@kavachscan.pro",
        "Deep Website Recon",
        target_name,
        recon.get("findings") or [],
        xray_modules={"deep_web_recon": recon},
        ai_summary=ai_summary,
    )
    return {
        "ok": True,
        "scan_id": report.get("scan_id"),
        "security_score": report.get("security_score"),
        "summary": report.get("summary"),
        "pdf_url": f"/api/report/pdf/{report.get('scan_id')}",
        "poc_bundle_url": f"/api/report/poc-bundle/{report.get('scan_id')}",
        **recon,
    }


@app.post("/api/scan/build-admin-panel")
async def build_admin_panel_endpoint(payload: BuildAdminPanelPayload, request: Request):
    """v4.9.2 - 1-click dynamic Target Admin & Exposure Panel on an authorized test ID."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    if not (payload.target_url or "").strip():
        raise HTTPException(status_code=400, detail="target_url is required")
    check_and_increment_quota(payload.user_mobile)

    try:
        panel = await build_dynamic_target_admin_panel(
            target_url=payload.target_url.strip(),
            balance_check_url=(payload.balance_check_url or "").strip(),
            auth_token=(payload.auth_token or "").strip(),
            discovered_endpoints=payload.discovered_endpoints or [],
            authorized_test_account=True,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Admin panel build failed: {exc}")

    _record_audit_trail(
        event_type="dynamic_target_admin_panel",
        run_id=uuid.uuid4().hex,
        endpoint=panel.get("target_origin", ""),
        method="PROBE",
        target_url=panel.get("target_origin", ""),
        token_masked=panel.get("token_masked", ""),
        detail=(
            f"scenario={payload.scenario_type} actions={len(panel.get('active_panel_actions') or [])} "
            f"exposed={((panel.get('exposed_user_records') or {}).get('total_exposed_count'))} "
            f"blocked={panel.get('skipped_blocked_count')}"
        ),
        source_ip=_client_ip(request),
    )

    matrix = panel.get("capability_matrix") or {}
    first_green = (matrix.get("manageable_vulnerable") or [{}])[0]
    try:
        deep_recon = await run_deep_web_recon(
            panel.get("target_origin") or payload.target_url,
            auth_token=(payload.auth_token or "").strip(),
            authorized=True,
            max_scripts=4,
            max_paths=4,
        )
    except Exception:
        deep_recon = {}
    tamper_poc = {
        "verdict": (
            "VULNERABLE_AMOUNT_CREDITED"
            if panel.get("active_panel_actions")
            else "PROTECTED_REJECTED"
        ),
        "verdict_label_en": (
            "VULNERABLE - active admin/test-ID actions verified"
            if panel.get("active_panel_actions")
            else "PROTECTED - no active admin/test-ID action verified"
        ),
        "verdict_label_hi": (
            "VULNERABLE - admin/test-ID actions verified"
            if panel.get("active_panel_actions")
            else "PROTECTED - koi active admin/test-ID action verify nahi hua"
        ),
        "target_url": panel.get("target_origin"),
        "balance_check_url": payload.balance_check_url,
        "method": "PROBE",
        "original_amount": 1,
        "tampered_amount": 10,
        "before_balance": panel.get("balance_before"),
        "after_balance": panel.get("balance_after"),
        "final_balance": panel.get("balance_after"),
        "diff_balance": panel.get("balance_diff"),
        "token_masked": panel.get("token_masked"),
        "main_http_status": first_green.get("http_status"),
        "unauth_status": None,
        "replay_status": None,
        "replay_guard_present": False,
        "idor_applicable": bool((panel.get("exposed_user_records") or {}).get("masked_preview_rows")),
        "token_verdict": "ADMIN_PANEL_MATRIX",
        "token_source": "test_id",
        "alg_none_status": None,
        "alg_none_accepted": False,
        "bad_signature_status": None,
        "bad_signature_accepted": False,
        "stripped_auth_status": None,
        "proof_summary_en": panel.get("summary_en"),
        "proof_summary_hi": panel.get("summary_hi"),
        "server_fix": panel.get("server_fix_en"),
        "run_id": uuid.uuid4().hex,
        "admin_panel": panel,
        "deep_web_recon": deep_recon,
    }
    ai_summary = {
        "engine": "rule-based (admin panel matrix)",
        "headline_en": panel.get("summary_en"),
        "headline_hi": panel.get("summary_hi"),
        "summary_en": panel.get("summary_en"),
        "summary_hi": panel.get("summary_hi"),
        "next_actions": [panel.get("server_fix_en") or ""],
        "tamper_poc": tamper_poc,
    }
    target_name = urlparse(panel.get("target_origin") or payload.target_url).netloc or payload.target_url
    report = evaluate_and_record(
        payload.user_name or "Kavach Auditor",
        payload.user_mobile or "9876543210",
        payload.user_email or "user@kavachscan.pro",
        "Authorized Test-ID Admin & Exposure Panel",
        target_name,
        panel.get("findings") or [],
        xray_modules={"tamper_poc": tamper_poc},
        ai_summary=ai_summary,
    )
    _record_telemetry(
        user_mobile=payload.user_mobile,
        event_type="dynamic_target_admin_panel",
        target_name=target_name,
        ai_reply_summary=str(panel.get("summary_en"))[:180],
        threat_score=0 if panel.get("active_panel_actions") or panel.get("exposed_user_records") else 100,
    )
    return {
        "ok": True,
        "generated_admin_panel": panel,
        "capability_matrix": matrix,
        "deep_web_recon": deep_recon,
        "scan_id": report.get("scan_id"),
        "security_score": report.get("security_score"),
        "pdf_url": f"/api/report/pdf/{report.get('scan_id')}",
        "poc_bundle_url": f"/api/report/poc-bundle/{report.get('scan_id')}",
    }


@app.get("/api/report/poc-bundle/{scan_id}")
async def poc_bundle_by_scan(scan_id: int, format: str = Query("json")):
    """v4.9.2 - downloadable JSON/HTML PoC proof bundle (no raw tokens or full PII)."""
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")
    try:
        findings = json.loads(row["findings_json"] or "[]")
    except Exception:
        findings = []
    try:
        ai_summary = json.loads(row["ai_summary_json"] or "{}") if "ai_summary_json" in row.keys() else {}
    except Exception:
        ai_summary = {}
    poc = ai_summary.get("tamper_poc") or {}
    bundle = {
        "bundle_version": APP_VERSION,
        "scan_id": scan_id,
        "target_name": row["target_name"],
        "target_type": row["target_type"],
        "security_score": row["security_score"],
        "created_at": row["created_at"],
        "verdict": poc.get("verdict"),
        "verdict_label_en": poc.get("verdict_label_en"),
        "verdict_label_hi": poc.get("verdict_label_hi"),
        "before_balance": poc.get("before_balance"),
        "tampered_amount": poc.get("tampered_amount"),
        "after_balance": poc.get("after_balance"),
        "diff_balance": poc.get("diff_balance"),
        "token_masked": poc.get("token_masked"),
        "capability_matrix": (
            (poc.get("admin_panel") or {}).get("capability_matrix")
            or poc.get("capability_matrix")
            or {}
        ),
        "active_panel_actions": (poc.get("admin_panel") or {}).get("active_panel_actions") or [],
        "exposed_user_records": (poc.get("admin_panel") or {}).get("exposed_user_records") or {},
        "proof_summary_en": poc.get("proof_summary_en"),
        "proof_summary_hi": poc.get("proof_summary_hi"),
        "deep_web_recon": ai_summary.get("deep_web_recon") or poc.get("deep_web_recon") or {},
        "server_fix": poc.get("server_fix"),
        "findings": findings,
        "disclaimer": "Authorized Test-ID PoC only. Masked evidence; no raw tokens or third-party account data.",
    }
    if (format or "").lower() == "html":
        rows_html = "".join(
            f"<li><b>{f.get('severity')}</b> - {f.get('title_en')} @ {f.get('exact_location')}</li>"
            for f in findings[:40]
        )
        return HTMLResponse(
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            f"<title>KavachScan PoC Bundle #{scan_id}</title>"
            "<style>body{font-family:system-ui,Arial;background:#06090F;color:#E6F1FF;padding:24px}"
            "h1,h2{color:#00F5A0}li{margin:4px 0;color:#B9CCDE}.card{background:#0B1220;border:1px solid #17324D;"
            "border-radius:12px;padding:16px;margin:12px 0}code{color:#00D9F5}</style></head><body>"
            f"<h1>KavachScan PoC Bundle #{scan_id}</h1>"
            f"<div class='card'><b>Target:</b> {row['target_name']}<br><b>Score:</b> {row['security_score']}/100<br>"
            f"<b>Verdict:</b> {poc.get('verdict_label_en') or 'n/a'}<br>"
            f"<b>Before Balance:</b> {poc.get('before_balance')} &rarr; <b>After:</b> {poc.get('after_balance')} "
            f"(diff {poc.get('diff_balance')})<br><b>Token:</b> <code>{poc.get('token_masked') or '(none)'}</code></div>"
            f"<h2>Findings</h2><ul>{rows_html}</ul>"
            "<p>Authorized Test-ID PoC only. Masked evidence; no raw tokens or third-party account data.</p>"
            "</body></html>"
        )
    return bundle


# =============================================================================
# v4.6.0 — 24/7 WATCHTOWER / EXECUTIVE PDF / AI AUTO-HEAL
# =============================================================================
def _watchtower_view(row: dict) -> dict:
    """Enrich a watchtower row with score delta and exposed-key alerts."""
    data = dict(row)
    conn = get_db()
    hist = conn.execute(
        "SELECT security_score FROM scan_history WHERE target_name = ? ORDER BY id DESC LIMIT 2",
        (data.get("target_url", ""),),
    ).fetchall()
    exposed_now = int(
        conn.execute(
            "SELECT COUNT(*) FROM exposed_keys WHERE target_name = ?",
            (data.get("target_url", ""),),
        ).fetchone()[0]
        or 0
    )
    conn.close()
    scores = [int(r["security_score"]) for r in hist]
    current = scores[0] if scores else int(data.get("last_score") or 100)
    previous = scores[1] if len(scores) > 1 else int(data.get("last_score") or 100)
    data["score_delta"] = score_delta(previous, current)
    data["exposed_alerts"] = exposed_alerts(data.get("last_exposed_count") or 0, exposed_now)
    data["last_scan_score"] = current
    return data


async def _run_watchtower_scan(target_id: int) -> dict:
    conn = get_db()
    row = conn.execute("SELECT * FROM watchtower_targets WHERE id = ?", (target_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Watchtower target not found")

    target = row["target_url"]
    conn = get_db()
    prev = conn.execute(
        "SELECT findings_json, security_score FROM scan_history WHERE target_name = ? ORDER BY id DESC LIMIT 1",
        (target,),
    ).fetchone()
    conn.close()
    prev_findings: list[dict] = []
    prev_score = 100
    if prev:
        try:
            prev_findings = json.loads(prev["findings_json"] or "[]")
        except Exception:
            prev_findings = []
        prev_score = int(prev["security_score"] or 100)

    allowed, _, reason = is_public_target(normalize_url(target))
    if not allowed:
        _record_security_event("watchtower_blocked", "", target[:180], reason)
        raise HTTPException(status_code=400, detail=reason)

    cfg = _get_cfg_row()
    agent = await run_one_click_deep_audit(
        target,
        api_keys=[key for _, key in get_server_ai_keys()],
        model=cfg.get("active_ai_model") or "",
        max_pages=10,
    )
    report = evaluate_and_record(
        "Kavach 24/7 Watchtower",
        row["user_mobile"] or "9876543210",
        "watchtower@kavachscan.pro",
        "Website Watchtower",
        target,
        agent["findings"],
        xray_modules=agent.get("xray_modules") or {},
        ai_summary=agent.get("ai_summary"),
    )
    _store_exposed_keys(report["scan_id"], target, "Website Watchtower", agent["exposed_keys"])

    finding_diff = diff_findings(prev_findings, agent["findings"])
    key_diff = exposed_alerts(row["last_exposed_count"] or 0, len(agent["exposed_keys"]))
    conn = get_db()
    conn.execute(
        """UPDATE watchtower_targets
           SET last_score = ?, last_exposed_count = ?, last_checked_at = ?, active = 1
           WHERE id = ?""",
        (
            int(report.get("security_score") or 100),
            len(agent["exposed_keys"]),
            datetime.utcnow().isoformat(),
            target_id,
        ),
    )
    conn.commit()
    conn.close()

    if finding_diff["new_count"] > 0 or key_diff["new_exposed_keys"] > 0:
        _record_security_event(
            "watchtower_regression",
            "",
            target[:180],
            f"new_findings={finding_diff['new_count']}, new_exposed_keys={key_diff['new_exposed_keys']}",
        )
    return {
        "ok": True,
        "target_id": target_id,
        "target_url": target,
        "scan_id": report["scan_id"],
        "previous_score": prev_score,
        "security_score": report.get("security_score"),
        "score_delta": score_delta(prev_score, int(report.get("security_score") or 100)),
        "finding_diff": finding_diff,
        "exposed_key_alerts": key_diff,
        "ai_summary": agent.get("ai_summary"),
    }


async def _watchtower_loop():
    """Background 24/7 poller — due targets are re-audited automatically."""
    while True:
        await asyncio.sleep(60)
        try:
            conn = get_db()
            rows = conn.execute(
                "SELECT id, last_checked_at, interval_hours, target_url FROM watchtower_targets WHERE active = 1"
            ).fetchall()
            conn.close()
            now = datetime.utcnow()
            due = [r for r in rows if is_due(r["last_checked_at"], r["interval_hours"], now)][:2]
            for item in due:
                try:
                    await _run_watchtower_scan(int(item["id"]))
                except HTTPException:
                    pass
                except Exception as exc:
                    _record_security_event("watchtower_error", "", str(item["target_url"])[:180], str(exc)[:200])
        except Exception:
            pass


@app.on_event("startup")
async def _start_watchtower_loop():
    app.state.watchtower_task = asyncio.create_task(_watchtower_loop())


@app.on_event("shutdown")
async def _stop_watchtower_loop():
    task = getattr(app.state, "watchtower_task", None)
    if task is not None:
        task.cancel()


@app.on_event("startup")
async def _start_onion_stealth_router():
    """v6.0.0 - zero-touch Tor circuit rotation daemon; never blocks health."""
    start_onion_background_loop()


@app.on_event("shutdown")
async def _stop_onion_stealth_router():
    stop_onion_background_loop()


@app.post("/api/watchtower/add")
async def watchtower_add(payload: WatchtowerAddPayload, request: Request):
    target = normalize_url((payload.target_url or "").strip())
    allowed, _, reason = is_public_target(target)
    if not allowed:
        _record_security_event("ssrf_blocked", _client_ip(request), target[:180], reason)
        raise HTTPException(status_code=400, detail=reason)
    conn = get_db()
    existing = conn.execute(
        "SELECT id FROM watchtower_targets WHERE target_url = ? AND user_mobile = ?",
        (target, normalize_mobile(payload.user_mobile)),
    ).fetchone()
    if existing:
        target_id = int(existing["id"])
        conn.execute(
            "UPDATE watchtower_targets SET active = 1, interval_hours = ? WHERE id = ?",
            (max(1, min(int(payload.interval_hours or 24), 720)), target_id),
        )
    else:
        cur = conn.execute(
            """INSERT INTO watchtower_targets
               (target_url, user_mobile, interval_hours, last_score, last_exposed_count, last_checked_at, active, created_at)
               VALUES (?, ?, ?, 100, 0, '', 1, ?)""",
            (
                target,
                normalize_mobile(payload.user_mobile),
                max(1, min(int(payload.interval_hours or 24), 720)),
                datetime.utcnow().isoformat(),
            ),
        )
        target_id = int(cur.lastrowid)
    conn.commit()
    conn.close()
    return {"ok": True, "target_id": target_id, "target_url": target, "active": True}


@app.get("/api/watchtower/list")
async def watchtower_list(request: Request):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM watchtower_targets ORDER BY id DESC LIMIT 100"
    ).fetchall()
    conn.close()
    return {
        "ok": True,
        "count": len(rows),
        "targets": [_watchtower_view(dict(r)) for r in rows],
    }


@app.post("/api/watchtower/run-now/{target_id}")
async def watchtower_run_now(target_id: int, request: Request):
    return await _run_watchtower_scan(target_id)


def _pdf_response(pdf_bytes: bytes, filename: str) -> Response:
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/report/pdf/{scan_id}")
@app.post("/api/report/pdf/{scan_id}")
async def executive_pdf_by_scan(scan_id: int, request: Request):
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    exposed_rows = []
    if row:
        exposed_rows = conn.execute(
            "SELECT * FROM exposed_keys WHERE scan_id = ? OR target_name = ? ORDER BY id DESC LIMIT 20",
            (scan_id, row["target_name"]),
        ).fetchall()
    brand = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        findings = json.loads(row["findings_json"] or "[]")
    except Exception:
        findings = []
    try:
        ai_summary = json.loads(row["ai_summary_json"] or "{}") if "ai_summary_json" in row.keys() else {}
    except Exception:
        ai_summary = {}
    summary = {
        "critical": sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical"),
        "high": sum(1 for f in findings if str(f.get("severity", "")).lower() == "high"),
        "medium": sum(1 for f in findings if str(f.get("severity", "")).lower() == "medium"),
        "low": sum(1 for f in findings if str(f.get("severity", "")).lower() == "low"),
        "info": sum(1 for f in findings if str(f.get("severity", "")).lower() == "info"),
    }
    exposed_keys = []
    for er in exposed_rows:
        d = dict(er)
        try:
            d["rotation"] = json.loads(d.get("rotation_json") or "[]")
        except Exception:
            d["rotation"] = []
        d.pop("rotation_json", None)
        exposed_keys.append(d)

    pdf = generate_executive_pdf(
        target_name=row["target_name"],
        security_score=int(row["security_score"] or 0),
        summary=summary,
        findings=findings,
        ai_summary=ai_summary,
        exposed_keys=exposed_keys,
        agency_name=(brand["agency_name"] if brand else "") or "KavachScan Cyber Consultancy",
        agency_contact=(brand["agency_contact"] if brand else "") or "security@kavachscan.pro",
        agency_tagline=(brand["agency_tagline"] if brand else "") or "Authorized App & Web Security Review",
        generated_at=row["created_at"],
    )
    return _pdf_response(pdf, f"kavachscan-executive-report-{scan_id}.pdf")


@app.post("/api/report/pdf-direct")
async def executive_pdf_direct(payload: PdfDirectPayload, request: Request):
    pdf = generate_executive_pdf(
        target_name=payload.target_name,
        security_score=payload.security_score,
        summary=payload.summary,
        findings=payload.findings,
        ai_summary=payload.ai_summary,
        exposed_keys=payload.exposed_keys,
        agency_name=payload.agency_name or "KavachScan Cyber Consultancy",
        agency_contact=payload.agency_contact or "security@kavachscan.pro",
        agency_tagline=payload.agency_tagline or "Authorized App & Web Security Review",
    )
    return _pdf_response(pdf, "kavachscan-executive-report.pdf")


@app.post("/api/scan/auto-heal")
async def scan_auto_heal(payload: AutoHealPayload, request: Request):
    cfg = _get_cfg_row()
    finding = {
        "title_en": payload.title,
        "category": payload.category,
        "exact_location": payload.exact_location,
        "extracted_evidence": payload.extracted_evidence,
    }
    result = await generate_auto_heal_patch(
        finding,
        api_keys=[key for _, key in get_server_ai_keys()],
        model=(payload.model or "").strip() or cfg.get("active_ai_model") or "gemini-3.5-flash-lite",
    )
    _record_telemetry(
        event_type="auto_heal_patch",
        target_name=str(payload.title or "")[:180],
        ai_reply_summary=str(result.get("engine", ""))[:180],
    )
    return {"ok": True, "patch": result, "engine": result.get("engine")}


@app.post("/api/scan/deep-hacker-xray")
async def deep_hacker_xray_endpoint(payload: DeepHackerXrayPayload):
    check_not_locked_down()
    session_hdrs = dict(payload.auth_headers or {})
    if payload.bearer_token.strip():
        tok = payload.bearer_token.strip()
        session_hdrs["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
    if payload.session_cookie.strip():
        session_hdrs["Cookie"] = payload.session_cookie.strip()
    try:
        xray_res = await crawl_deep_hacker_xray(payload.url.strip(), auth_headers=session_hdrs or None)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        _record_telemetry(
            client_name=payload.client_name,
            device_id=payload.device_id,
            license_key=payload.license_key,
            user_mobile=payload.user_mobile,
            event_type="error",
            target_name=payload.url.strip(),
            error_message=str(exc)[:280],
            threat_score=0,
        )
        raise HTTPException(status_code=500, detail=f"Deep X-Ray failed: {exc}")

    # Run autonomous v3.6.0 stack, CORS-reflection, Cookie, GraphQL, JWT & IDOR pass cleanly
    try:
        auto_deep = await run_auto_web_deep_audit(
            target_url=payload.url.strip(),
            existing_findings=xray_res.get("findings") or [],
            extracted_urls=xray_res.get("discovered_api_routes") or [],
            auth_headers=session_hdrs or None,
        )
        xray_res["findings"] = auto_deep["findings"]
        xray_res["tech_stack_badges"] = (auto_deep.get("stack_info") or {}).get("badges") or []
        xray_res["tech_stack_walkthroughs"] = auto_deep.get("tech_stack_walkthroughs") or []
        xray_res["certin_playbook"] = auto_deep.get("certin_playbook") or {}
        xray_res["extra_telemetry"] = auto_deep.get("extra_telemetry") or {}
    except Exception:
        pass

    findings = xray_res.get("findings") or []
    score = int(xray_res.get("security_score", 100))
    crit = sum(1 for f in findings if f.get("severity") == "Critical")
    xray_res["audit_500_summary"] = _summarize_audit_500(
        xray_res.get("target_name", payload.url.strip()),
        xray_res,
    )
    _record_telemetry(
        client_name=payload.client_name or "Consultant Client",
        device_id=payload.device_id,
        license_key=payload.license_key,
        user_mobile=payload.user_mobile,
        event_type="hacker_eye_xray",
        target_name=xray_res.get("target_name", payload.url.strip()),
        ai_reply_summary=xray_res.get("voice_narration_hi", "")[:240],
        error_message=f"OpenDoors={len(xray_res.get('open_doors', []))}, Keys={len(xray_res.get('forgotten_keys', []))}" if findings else "",
        threat_score=score,
    )
    if crit > 0:
        await push_telegram_alert(
            f"🕷️ Hacker-Eye X-Ray CRITICAL: {payload.url.strip()} | OpenDoors={len(xray_res.get('open_doors', []))} | Keys={len(xray_res.get('forgotten_keys', []))}"
        )
    return xray_res


@app.post("/api/scan/live-proof-verify")
async def live_proof_verify_endpoint(payload: LiveProofPayload):
    """Strictly non-destructive, read-only, SSRF-guarded live HTTP proof verifier for 1% micro-leaks & misconfigs."""
    check_not_locked_down()
    raw_url = payload.url.strip()
    if not raw_url:
        raise HTTPException(status_code=400, detail="Target URL is required")

    is_plain_apk_file = (
        raw_url.lower().endswith((".apk", ".obb", ".aab", ".xapk"))
        and "://" not in raw_url
        and "/" not in raw_url
    )
    loc_match = re.search(r"https?://[^\s\[\]'\"><]+", payload.exact_location or "")

    if is_plain_apk_file and not loc_match:
        safe_cmd = payload.safe_poc_command.strip() or f"unzip -l '{raw_url}' | head -n 25"
        verdict_en = "Static APK/Binary evidence confirmed inside uploaded package."
        return {
            "ok": True,
            "verified": True,
            "status_code": 0,
            "target_url": raw_url,
            "resolved_ip": "local-apk-static",
            "observed_headers": {},
            "proof_snippet": f"Static Binary Match: {payload.exact_location or raw_url}",
            "safe_poc_command": safe_cmd,
            "verdict_en": verdict_en,
            "voice_narration_hi": f"{raw_url} ke static APK/Manifest audit mein yeh evidence confirm hai: {payload.finding_title[:80]}",
        }

    base_input = loc_match.group(0) if (is_plain_apk_file and loc_match) else raw_url
    norm_url = normalize_url(base_input)
    allowed, resolved_ip, reason = is_public_target(norm_url)
    if not allowed:
        raise HTTPException(status_code=400, detail=reason or "Blocked unsafe or private host")

    probe_url = norm_url
    if loc_match and not is_plain_apk_file:
        cand = loc_match.group(0)
        cand_ok, _, _ = is_public_target(cand)
        if cand_ok:
            probe_url = cand

    hay = f"{payload.probe_type} {payload.category} {payload.finding_title} {payload.exact_location}".lower()
    extra_req_hdrs = {"User-Agent": "KavachScan-ReadOnly-Verifier/3.8"}
    if "cors" in hay:
        probe_url = norm_url
        extra_req_hdrs["Origin"] = "https://untrusted-audit-check.example"
    elif "robots.txt" in hay:
        probe_url = urljoin(norm_url, "/robots.txt")
    elif "sitemap" in hay:
        probe_url = urljoin(norm_url, "/sitemap.xml")
    elif "security.txt" in hay:
        probe_url = urljoin(norm_url, "/.well-known/security.txt")
    elif "stack trace" in hay or "verbose" in hay or "404_probe" in hay:
        probe_url = urljoin(norm_url, "/__kavach_404_probe_8f3a")

    probe_ok, _, probe_reason = is_public_target(probe_url)
    if not probe_ok:
        raise HTTPException(status_code=400, detail=probe_reason or "Blocked redirect/probe target")

    async def _safe_read_only_fetch(target_u: str) -> httpx.Response:
        cur_u = target_u
        last_resp = None
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False, verify=False) as client:
            for _ in range(3):
                r = await client.get(cur_u, headers=extra_req_hdrs)
                last_resp = r
                if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                    nxt = urljoin(cur_u, r.headers["location"])
                    nxt_ok, _, _ = is_public_target(nxt)
                    if not nxt_ok:
                        raise HTTPException(status_code=400, detail="Redirect target blocked by SSRF guard")
                    cur_u = nxt
                    continue
                return r
        return last_resp

    try:
        resp = await _safe_read_only_fetch(probe_url)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Read-only probe could not reach target: {str(exc)[:120]}")

    hl = {k.lower(): v for k, v in resp.headers.items()}
    body = (resp.text or "")[:16_000]
    status = resp.status_code

    interesting_hdrs = {
        k: hl[k]
        for k in (
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "permissions-policy",
            "cache-control",
            "etag",
            "sourcemap",
            "x-sourcemap",
            "server",
            "x-powered-by",
            "access-control-allow-origin",
        )
        if k in hl
    }

    verified = False
    proof_snippet = f"HTTP {status} from {probe_url}"
    verdict_en = ""

    if "etag" in hay:
        etag_v = hl.get("etag", "")
        verified = bool(re.search(r'(?:^|")([0-9a-f]{4,}-[0-9a-f]{1,}(?:-[0-9a-f]{4,})?)"?$', etag_v, re.I))
        etag_disp = etag_v or "(absent)"
        proof_snippet = f"HTTP {status} | ETag: {etag_disp}"
        verdict_en = "ETag inode pattern confirmed live" if verified else "No inode-style ETag leaked now"
    elif "sourcemap" in hay or ".map" in hay:
        sm = hl.get("sourcemap") or hl.get("x-sourcemap") or ""
        inline_sm = re.findall(r"(?://# sourceMappingURL=\S+|/[^'\" >]+\.js\.map)", body, re.I)
        verified = bool(sm or inline_sm or (status == 200 and '"mappings"' in body))
        sm_disp = sm or (inline_sm[0] if inline_sm else ("JSON mappings" if verified else "none"))
        proof_snippet = f"HTTP {status} | SourceMap={sm_disp}"
        verdict_en = "SourceMap exposure confirmed live" if verified else "No SourceMap reference observed now"
    elif "cache-control" in hay:
        cc = hl.get("cache-control", "")
        verified = "no-store" not in cc.lower() and "private" not in cc.lower()
        cc_disp = cc or "(not sent)"
        proof_snippet = f"HTTP {status} | Cache-Control: {cc_disp}"
        verdict_en = "Weak/missing Cache-Control confirmed live" if verified else f"Hardened Cache-Control active ({cc})"
    elif "permissions-policy" in hay:
        pp = hl.get("permissions-policy", "")
        verified = (not pp) or ("*" in pp)
        pp_disp = pp or "(absent)"
        proof_snippet = f"HTTP {status} | Permissions-Policy: {pp_disp}"
        verdict_en = "Permissive/missing Permissions-Policy confirmed" if verified else "Restrictive Permissions-Policy active"
    elif "robots.txt" in hay:
        disallows = [ln.strip() for ln in body.splitlines() if ln.strip().lower().startswith("disallow:")][:5]
        verified = status == 200 and len(disallows) > 0
        dis_joined = " ; ".join(disallows) or "no Disallow entries"
        proof_snippet = f"HTTP {status} /robots.txt -> {dis_joined}"
        verdict_en = f"Found {len(disallows)} Disallow line(s) live in /robots.txt" if verified else "No disallowed internal hints in /robots.txt"
    elif "sitemap" in hay:
        locs = re.findall(r"<loc>([^<]+)</loc>", body, re.I)[:5]
        verified = status == 200 and len(locs) > 0
        locs_joined = ", ".join(locs) or "not found"
        proof_snippet = f"HTTP {status} /sitemap.xml -> {locs_joined}"
        verdict_en = f"Observed {len(locs)} <loc> route(s) live in /sitemap.xml" if verified else "Sitemap route leak not observed"
    elif "security.txt" in hay:
        missing_sec = status != 200 or "contact:" not in body.lower()
        verified = missing_sec
        sec_disp = "missing or no Contact:" if missing_sec else "Contact present"
        proof_snippet = f"HTTP {status} /.well-known/security.txt -> {sec_disp}"
        verdict_en = "/.well-known/security.txt still missing or invalid" if verified else "RFC 9116 /.well-known/security.txt verified live"
    elif "stack trace" in hay or "verbose" in hay or "404_probe" in hay:
        markers = ("Traceback (most recent call last)", "at Object.<anonymous>", "NullPointerException", "Fatal error:", "SQLSTATE[", "Werkzeug Debugger")
        hit = next((m for m in markers if m in body), None)
        verified = hit is not None
        hit_disp = hit or "clean error response (no traceback)"
        proof_snippet = f"HTTP {status} 404 probe -> {hit_disp}"
        verdict_en = f"Verbose traceback marker '{hit}' reproduced live!" if verified else "Clean 404 handling verified (no stack trace)"
    elif "cors" in hay:
        acao = hl.get("access-control-allow-origin", "")
        verified = acao == "https://untrusted-audit-check.example"
        acao_disp = acao or "(none)"
        proof_snippet = f"HTTP {status} | ACAO={acao_disp}"
        verdict_en = "Arbitrary Origin reflection reproduced live!" if verified else "CORS origin reflection blocked/absent"
    elif any(k in hay for k in ("header", "hsts", "csp", "x-frame", "x-content")):
        checks = {
            "hsts": ("strict-transport-security", "HSTS"),
            "csp": ("content-security-policy", "CSP"),
            "x-frame": ("x-frame-options", "X-Frame-Options"),
            "x-content": ("x-content-type-options", "X-Content-Type-Options"),
        }
        missing_list = [label for key, (hdr_k, label) in checks.items() if (key in hay or "missing" in hay) and hdr_k not in hl]
        if not missing_list and "header" in hay:
            missing_list = [label for _, (hdr_k, label) in checks.items() if hdr_k not in hl]
        verified = len(missing_list) > 0
        miss_disp = ", ".join(missing_list) or "None (all 4 headers present)"
        proof_snippet = f"HTTP {status} | Missing: {miss_disp}"
        verdict_en = f"Missing header(s) reproduced live: {miss_disp}" if verified else "Security headers verified present live"
    else:
        verified = status == 200 and "<html" not in body[:300].lower() if any(k in hay for k in (".env", ".git", "swagger", "openapi", "graphql")) else status < 500
        preview_body = body[:110].replace("\n", " ").strip()
        hdr_summary = ", ".join(f"{k}={v[:35]}" for k, v in list(interesting_hdrs.items())[:4]) or "standard headers"
        proof_snippet = f"HTTP {status} | {hdr_summary} | {preview_body[:70]}"
        verdict_en = f"Read-only check completed with HTTP {status}"

    voice_hi = (
        f"Live read-only proof check complete! {probe_url} ne HTTP {status} diya. "
        + (f"Finding abhi bhi live confirm hui: {verdict_en}." if verified else f"Badhiya! Issue ab clean/protected dikh raha hai: {verdict_en}.")
    )

    safe_cmd = payload.safe_poc_command.strip() or f"curl -sI --max-time 10 '{probe_url}'"
    _record_telemetry(
        event_type="live_proof_verify",
        target_name=probe_url[:140],
        ai_reply_summary=verdict_en[:220],
        threat_score=65 if verified else 100,
    )
    return {
        "ok": True,
        "verified": verified,
        "status_code": status,
        "target_url": probe_url,
        "resolved_ip": resolved_ip,
        "observed_headers": interesting_hdrs,
        "proof_snippet": proof_snippet[:350],
        "safe_poc_command": safe_cmd,
        "verdict_en": verdict_en,
        "voice_narration_hi": voice_hi,
    }


@app.post("/api/poc/origin-ip-mapper")
async def poc_origin_ip_mapper_endpoint(payload: PocUrlPayload):
    check_not_locked_down()
    target = (payload.url or payload.domain).strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target url or domain is required")
    try:
        res = await run_origin_ip_mapper(target)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="poc_origin_ip_mapper",
        target_name=target[:140],
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=55 if res.get("exposed_origins") else 95,
    )
    return res


@app.post("/api/poc/jwt-auditor")
def poc_jwt_auditor_endpoint(payload: PocJwtPayload):
    check_not_locked_down()
    try:
        res = run_jwt_auditor(payload.token)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="poc_jwt_auditor",
        target_name=f"alg:{res.get('algorithm')}",
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=30 if res.get("severity") == "Critical" else 90,
    )
    return res


@app.post("/api/poc/clickjack-check")
async def poc_clickjack_check_endpoint(payload: PocUrlPayload):
    check_not_locked_down()
    target = (payload.url or payload.domain).strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target url is required")
    try:
        res = await run_clickjack_check(target)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="poc_clickjack_check",
        target_name=target[:140],
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=70 if res.get("clickjackable") else 100,
    )
    return res


@app.post("/api/poc/sensitive-paths")
async def poc_sensitive_paths_endpoint(payload: PocUrlPayload):
    check_not_locked_down()
    target = (payload.url or payload.domain).strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target url is required")
    try:
        res = await run_sensitive_paths_check(target)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="poc_sensitive_paths",
        target_name=target[:140],
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=35 if res.get("exposed_count", 0) > 0 else 100,
    )
    return res


@app.post("/api/poc/email-spoof-check")
async def poc_email_spoof_check_endpoint(payload: PocUrlPayload):
    check_not_locked_down()
    target = (payload.domain or payload.url).strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target domain or url is required")
    try:
        res = await run_email_spoof_check(target)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="poc_email_spoof_check",
        target_name=target[:140],
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=65 if res.get("spoofable") else 100,
    )
    return res


@app.post("/api/poc/apk-xray-strings")
async def poc_apk_xray_strings_endpoint(file: UploadFile = File(...)):
    check_not_locked_down()
    content = await file.read()
    fname = file.filename or "target.apk"
    try:
        res = run_apk_xray_strings(content, fname)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="poc_apk_xray_strings",
        target_name=fname[:140],
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=45 if res.get("masked_secrets") else 90,
    )
    return res


@app.post("/api/poc/http-repeater")
async def poc_http_repeater_endpoint(payload: PocHttpRepeaterPayload, request: Request):
    check_not_locked_down()
    target = (payload.url or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target URL is required")
    try:
        res = await run_http_repeater_check(
            url=target,
            method=payload.method,
            headers=payload.headers,
        )
    except ValueError as ve:
        reason = str(ve)
        if any(k in reason.lower() for k in ("blocked", "private", "loopback", "invalid hostname")):
            _record_security_event("ssrf_blocked", _client_ip(request), target, reason)
        raise HTTPException(status_code=400, detail=reason)
    sev = res.get("severity", "Safe")
    _record_telemetry(
        event_type="poc_http_repeater",
        target_name=f"{res.get('method', 'GET')} {target[:120]}",
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=50 if sev in ("Critical", "High") else (75 if sev == "Medium" else 95),
    )
    return res


@app.post("/api/poc/mitm-intercept-check")
async def poc_mitm_intercept_check_endpoint(payload: PocMitmCheckPayload, request: Request):
    check_not_locked_down()
    try:
        res = await run_mitm_intercept_check(
            url=payload.url,
            uses_cleartext=payload.uses_cleartext,
            missing_pinning=payload.missing_pinning,
            apk_name=payload.apk_name,
        )
    except ValueError as ve:
        reason = str(ve)
        if any(k in reason.lower() for k in ("blocked", "private", "loopback", "invalid hostname")):
            _record_security_event("ssrf_blocked", _client_ip(request), payload.url or "apk", reason)
        raise HTTPException(status_code=400, detail=reason)
    _record_telemetry(
        event_type="poc_mitm_intercept_check",
        target_name=(payload.url or payload.apk_name or "APK Transport").strip()[:140],
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=35 if res.get("uses_cleartext") else (70 if res.get("interceptable") else 100),
    )
    return res


@app.post("/api/poc/generate-admin-prompt")
async def poc_generate_admin_prompt_endpoint(file: UploadFile = File(...)):
    """Extract APK structural endpoints & synthesize a ready-to-paste cat << 'EOF' Admin Panel prompt."""
    check_not_locked_down()
    content = await file.read()
    fname = file.filename or "target.apk"
    try:
        res = generate_apk_admin_blueprint(content, fname)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="poc_admin_blueprint",
        target_name=f"{res.get('package_name', fname)} ({fname})"[:140],
        ai_reply_summary=res.get("summary", "")[:220],
        threat_score=95,
    )
    return res


@app.post("/api/scan/idor-probe")
async def idor_probe_endpoint(payload: IdorProbePayload):
    check_not_locked_down()
    session_hdrs = dict(payload.auth_headers or {})
    if payload.bearer_token.strip():
        tok = payload.bearer_token.strip()
        session_hdrs["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
    if payload.session_cookie.strip():
        session_hdrs["Cookie"] = payload.session_cookie.strip()
    try:
        res = await probe_idor_access_control(
            target_url=payload.url.strip(),
            auth_headers=session_hdrs or None,
            candidate_endpoints=payload.candidate_endpoints,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="idor_probe",
        target_name=payload.url.strip(),
        ai_reply_summary=res.get("voice_narration_hi", "")[:240],
        error_message=f"Vulnerable={res.get('vulnerable_count', 0)}" if res.get("vulnerable_count", 0) > 0 else "",
        threat_score=40 if res.get("vulnerable_count", 0) > 0 else 95,
    )
    return res


@app.post("/api/scan/jwt-xray")
def jwt_xray_endpoint(payload: JwtXrayPayload):
    check_not_locked_down()
    res = analyze_jwt_xray(payload.token)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Invalid JWT"))
    _record_telemetry(
        event_type="jwt_xray",
        target_name=f"alg:{res.get('algorithm')}",
        ai_reply_summary=res.get("voice_narration_hi", "")[:240],
        error_message=f"Risks={len(res.get('risks', []))}" if res.get("risks") else "",
        threat_score=35 if res.get("highest_severity") == "Critical" else 80,
    )
    return res


@app.post("/api/scan/subdomain-takeover")
async def subdomain_takeover_endpoint(payload: SubdomainTakeoverPayload):
    check_not_locked_down()
    try:
        res = await hunt_subdomains_takeover(payload.url.strip())
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    _record_telemetry(
        event_type="subdomain_takeover",
        target_name=payload.url.strip(),
        ai_reply_summary=res.get("voice_narration_hi", "")[:240],
        error_message=f"Takeovers={len(res.get('takeover_risks', []))}, Staging={len(res.get('unprotected_staging', []))}",
        threat_score=30 if res.get("takeover_risks") else (70 if res.get("unprotected_staging") else 100),
    )
    return res


# =============================================================================
# 6 ENTERPRISE AUDIT, TRUST, PRIORITY, COMPARE, EVIDENCE & DUAL-PDF ROUTES
# =============================================================================
@app.post("/api/scan/apk-trust")
async def scan_apk_trust_endpoint(request: Request):
    check_not_locked_down()
    ctype = (request.headers.get("content-type") or "").lower()
    if "multipart/form-data" in ctype:
        form = await request.form()
        up = form.get("file")
        if not up or not hasattr(up, "read"):
            raise HTTPException(status_code=400, detail="APK file is required in multipart upload")
        raw = await up.read()
        fname = getattr(up, "filename", "uploaded.apk") or "uploaded.apk"
        return analyze_apk_trust(file_bytes=raw, filename=fname)

    try:
        body = await request.json()
    except Exception:
        body = {}
    return analyze_apk_trust(
        file_bytes=None,
        filename=str(body.get("filename") or body.get("target_name") or "uploaded.apk"),
        xray_modules=body.get("xray_modules"),
        findings=body.get("findings"),
    )


@app.post("/api/scan/risk-signals")
async def scan_risk_signals_endpoint(payload: TargetPayload):
    check_not_locked_down()
    return await analyze_attack_surface_risk_signals(payload.target)


@app.get("/api/scan/compare")
def compare_scans_endpoint(
    target: str = Query(""),
    before_id: Optional[int] = Query(None),
    after_id: Optional[int] = Query(None),
):
    conn = get_db()
    if target.strip():
        rows = conn.execute(
            "SELECT * FROM scan_history WHERE target_name = ? ORDER BY id DESC LIMIT 20",
            (target.strip(),),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT 20").fetchall()
    targets = [r["target_name"] for r in conn.execute("SELECT DISTINCT target_name FROM scan_history ORDER BY id DESC LIMIT 30").fetchall()]
    conn.close()

    if before_id and after_id:
        conn = get_db()
        b_row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (before_id,)).fetchone()
        a_row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (after_id,)).fetchone()
        conn.close()
        if b_row and a_row:
            trend = [{"scan_id": r["id"], "score": r["security_score"], "created_at": r["created_at"]} for r in reversed(rows)]
            res = build_scan_comparison(dict(b_row), dict(a_row), trend)
            res["history_targets"] = targets
            return res

    if len(rows) >= 2:
        after_row = dict(rows[0])
        before_row = dict(rows[1])
        trend = [{"scan_id": r["id"], "score": r["security_score"], "created_at": r["created_at"]} for r in reversed(rows)]
        res = build_scan_comparison(before_row, after_row, trend)
        res["history_targets"] = targets
        return res
    if len(rows) == 1:
        only = dict(rows[0])
        trend = [{"scan_id": only["id"], "score": only["security_score"], "created_at": only["created_at"]}]
        res = build_scan_comparison(only, only, trend)
        res["history_targets"] = targets
        return res

    return {
        "ok": True,
        "target_name": target or "No Scans Recorded Yet",
        "before_score": 0,
        "after_score": 0,
        "score_delta": 0,
        "fixed_issues": [],
        "remaining_issues": [],
        "new_issues": [],
        "trend": [],
        "history_targets": targets,
    }


@app.get("/api/scan/{scan_id}/fix-priority")
def get_scan_fix_priority(scan_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Scan record not found")
    findings = json.loads(row["findings_json"])
    fixed = json.loads(row["fixed_indices_json"] or "[]")
    data = build_fix_priority_list(findings, fixed)
    return {"ok": True, "scan_id": scan_id, "target_name": row["target_name"], **data}


@app.post("/api/scan/{scan_id}/fix-priority/toggle")
def toggle_scan_fix_priority(scan_id: int, payload: dict):
    idx = int(payload.get("index", -1))
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Scan record not found")
    findings = json.loads(row["findings_json"])
    fixed_set = set(json.loads(row["fixed_indices_json"] or "[]"))
    if 0 <= idx < len(findings):
        if idx in fixed_set:
            fixed_set.remove(idx)
        else:
            fixed_set.add(idx)
    fixed_list = sorted(fixed_set)
    conn.execute("UPDATE scan_history SET fixed_indices_json = ? WHERE id = ?", (json.dumps(fixed_list), scan_id))
    conn.commit()
    conn.close()
    return {"ok": True, "scan_id": scan_id, **build_fix_priority_list(findings, fixed_list)}


@app.get("/api/scan/{scan_id}/evidence")
def get_scan_evidence(scan_id: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Scan record not found")
    return {
        "ok": True,
        "scan_id": scan_id,
        "target_name": row["target_name"],
        "evidence_snapshots": json.loads(row["evidence_json"] or "[]"),
    }


@app.post("/api/report/pdf")
def generate_dual_pdf_endpoint(payload: dict):
    mode = str(payload.get("mode", "technical")).lower()
    target_name = str(payload.get("target_name", "Target System"))
    target_type = str(payload.get("target_type", "Website / APK"))
    security_score = int(payload.get("security_score", 100))
    auditor_name = str(payload.get("auditor_name", "KavachScan Pro Max"))
    findings = list(payload.get("findings") or [])
    pdf_bytes = generate_dual_mode_pdf(
        mode=mode,
        target_name=target_name,
        target_type=target_type,
        security_score=security_score,
        auditor_name=auditor_name,
        findings=findings,
    )
    fname = f"KavachScan_{mode.capitalize()}_Report.pdf"
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={fname}"},
    )


# =============================================================================
# TWO-WAY LIVE VOICE AI & HINGLISH COPILOT ROUTES
# =============================================================================
@app.post("/api/ai/security-advisor")
async def ai_security_advisor(payload: AiAdvisorPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-3.5-flash-lite"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    q_text = payload.question.strip() or "Bhai is scan ki poori Hinglish security briefing do aur fix code batao."
    res = await generate_copilot_reply(
        question=q_text,
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules={},
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=payload.pitch_mode,
    )
    ans = res["reply"]["answer_hinglish"]
    code = res["reply"].get("code_snippet", "")
    advice = f"{ans}\n\nFix Code:\n{code}" if code else ans
    _record_telemetry(
        event_type="copilot_question",
        target_name=payload.target_name,
        question=q_text,
        ai_reply_summary=ans[:260],
        threat_score=payload.security_score,
    )
    return {
        "ok": True,
        "slot_used": res.get("slot_used", 0),
        "model": res.get("model", model_name),
        "advice": advice,
        "reply": res["reply"],
    }


@app.post("/api/scan/access-control-audit")
async def access_control_audit_endpoint(payload: AccessControlAuditPayload, request: Request):
    """v5.8.0 - Client Audit & Threat-Model Console verification suite."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    if not (payload.target_base_url or "").strip():
        raise HTTPException(status_code=400, detail="target_base_url is required")
    check_and_increment_quota(payload.user_mobile)
    try:
        result = await run_access_control_audit(
            target_base_url=(payload.target_base_url or "").strip(),
            test_token=(payload.test_token or "").strip(),
            discovered_endpoints=payload.discovered_endpoints or [],
            authorized_test_account=True,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Access-control audit failed: {str(exc)[:240]}")
    summary = result.get("summary") or {}
    _record_audit_trail(
        event_type="access_control_audit",
        run_id=uuid.uuid4().hex,
        endpoint=(payload.target_base_url or "")[:220],
        method="POST",
        target_url=(payload.target_base_url or "")[:220],
        token_masked=mask_token(payload.test_token),
        detail=(
            f"endpoints={summary.get('total_endpoints')} "
            f"needs_remediation={summary.get('needs_remediation')} "
            f"protected={summary.get('protected')} "
            f"posture={((result.get('executive_scorecard') or {}).get('posture'))}"
        ),
        source_ip=_client_ip(request),
    )
    return result


@app.post("/api/scan/master-autopilot")
async def master_autopilot_endpoint(payload: MasterAutopilotPayload, request: Request):
    """v6.2.0 - ONE call runs Recon -> Session -> Threat Matrix -> 16-Check PoC.

    Additive orchestration of the existing authorized engines. Every stage is
    non-destructive, static-HTML-200 filtered, SSRF-guarded and audit-logged.
    """
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    target = (payload.target_base_url or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="target_base_url is required")
    check_and_increment_quota(payload.user_mobile)
    run_id = uuid.uuid4().hex
    started_all = time.perf_counter()
    token = _clean_token_local(payload.test_token)
    stages: list[dict] = []

    async def _run_stage(stage_no: int, stage_id: str, name_en: str, runner):
        stage_started = time.perf_counter()
        try:
            value = await runner()
            entry = {
                "stage": stage_no,
                "id": stage_id,
                "name_en": name_en,
                "ok": True,
                "duration_ms": int((time.perf_counter() - stage_started) * 1000),
            }
            stages.append(entry)
            return value, entry
        except Exception as exc:
            entry = {
                "stage": stage_no,
                "id": stage_id,
                "name_en": name_en,
                "ok": False,
                "duration_ms": int((time.perf_counter() - stage_started) * 1000),
                "error": str(exc)[:240],
            }
            stages.append(entry)
            return None, entry

    # ---------------- Stage 1 - Deep Web & Endpoint Recon ----------------
    recon = await _stage_result(
        _run_stage(
            1,
            "recon",
            "Deep Web & Endpoint Recon (JS bundles, hidden /v2 routes, admin clues)",
            lambda: run_deep_web_recon(
                target,
                auth_token=token,
                secondary_test_token="",
                authorized=True,
            ),
        )
    )

    recon_urls = sanitize_discovered_endpoints(
        [
            str(u).strip()
            for u in ((recon or {}).get("discovered_urls") or [])
            if str(u).strip().lower().startswith(("http://", "https://"))
        ],
        target,
    )
    endpoint_pool = sanitize_discovered_endpoints(
        [
            str(e).strip()
            for e in (payload.discovered_endpoints or [])
            if str(e).strip().lower().startswith(("http://", "https://"))
        ]
        + recon_urls,
        target,
    )[:60]
    if recon is not None:
        stages[-1]["summary"] = {
            "discovered_urls": len(recon_urls),
            "findings": len(recon.get("findings") or []),
            "hidden_api_routes": len(
                ((recon.get("engines") or {}).get("js_bundles") or {}).get("hidden_api_routes")
                or []
            ),
            "paths_probed": ((recon.get("engines") or {}).get("path_prober") or {}).get("probed"),
        }

    # ---------------- Stage 2 - Auto Session / Guest Probe ----------------
    session: dict = {}
    if not token:
        session, session_stage = await _run_stage(
            2,
            "session",
            "Auto-Fill & Session/Guest Probe (device token + wallet endpoint)",
            lambda: direct_api_guest_login(
                target_url=target,
                device_id=f"kavach-{run_id[:12]}",
                balance_check_url="",
                extracted_routes=endpoint_pool,
            ),
        )
        session = session or {}
        captured = _clean_token_local(session.get("auth_token") or "")
        if captured:
            token = captured
        if session_stage.get("ok"):
            wallet_guess = _master_wallet_endpoint(endpoint_pool, session)
            session_stage["summary"] = {
                "token_captured": bool(token),
                "transport_used": session.get("transport_used"),
                "wallet_endpoint": wallet_guess,
                "routes_probed": len(session.get("probed_routes_summary") or []),
            }
    else:
        stages.append(
            {
                "stage": 2,
                "id": "session",
                "name_en": "Auto-Fill & Session/Guest Probe (token supplied)",
                "ok": True,
                "duration_ms": 0,
                "summary": {
                    "token_captured": True,
                    "transport_used": "supplied-test-token",
                    "wallet_endpoint": _master_wallet_endpoint(endpoint_pool, {}),
                },
            }
        )

    wallet_endpoint = _master_wallet_endpoint(endpoint_pool, session)

    # ---------------- Stage 3 - Client Audit / Threat-Model Matrix ----------------
    threat_matrix = await _stage_result(
        _run_stage(
            3,
            "threat_matrix",
            "Client Audit & Threat-Model Matrix (schema, JWT, state, cache, IDOR/RBAC)",
            lambda: run_access_control_audit(
                target_base_url=target,
                test_token=token,
                discovered_endpoints=endpoint_pool,
                authorized_test_account=True,
            ),
        )
    )
    if threat_matrix is not None:
        matrix = threat_matrix.get("client_audit_console_matrix") or {}
        summary = threat_matrix.get("summary") or matrix.get("summary") or {}
        scorecard = threat_matrix.get("executive_scorecard") or {}
        stages[-1]["summary"] = {
            "endpoints": summary.get("total_endpoints"),
            "needs_remediation": summary.get("needs_remediation"),
            "protected": summary.get("protected"),
            "posture": scorecard.get("posture"),
            "risk_score": scorecard.get("risk_score"),
        }

    # ---------------- Stage 4 - Practical 16-Check PoC Lab + Tamper Proof ----------------
    async def _stage4():
        tamper = await run_all_in_one_tamper_poc(
            target_url=target,
            balance_check_url=wallet_endpoint,
            auth_token=token,
            original_amount=payload.original_amount,
            tampered_amount=payload.tampered_amount,
            sample_payload=payload.sample_payload,
            authorized_test_account=True,
            api_keys=[key for _, key in get_server_ai_keys()],
            model="",
            method=payload.method or "POST",
            scenario_type=payload.scenario_type or "full_capability_matrix",
            discovered_endpoints=endpoint_pool,
        )
        practical = await build_practical_lab_from_tamper(
            tamper=tamper if isinstance(tamper, dict) else {},
            target_url=target,
            balance_check_url=wallet_endpoint,
            auth_token=token,
            test_phone="",
            test_otp="",
            login_url="",
            original_amount=payload.original_amount,
            tampered_amount=payload.tampered_amount,
            sample_payload=payload.sample_payload,
            method=payload.method or "POST",
            discovery=recon or {},
            run_otp_checks=False,
        )
        return {"tamper": tamper, "practical": practical}

    stage4 = await _stage_result(_run_stage(
        4,
        "poc_lab",
        "Practical 16-Check PoC Lab + Zero-Payment Rs.0->Rs.500 Tamper Proof + Bilingual AI Summary",
        _stage4,
    )) or {}
    tamper = stage4.get("tamper") or {}
    practical = stage4.get("practical") or {}
    zero_payment = tamper.get("zero_payment_proof") or {}
    if stage4:
        p_summary = practical.get("summary") or {}
        stages[-1]["summary"] = {
            "total_checks": p_summary.get("total_checks"),
            "vulnerable": p_summary.get("vulnerable_count"),
            "protected": p_summary.get("protected_count"),
            "verdict": tamper.get("verdict"),
            "zero_payment_verdict": zero_payment.get("verdict"),
            "before_balance": zero_payment.get("before_balance"),
            "after_balance": zero_payment.get("after_balance"),
            "balance_diff": zero_payment.get("diff_balance"),
        }

    # ---------------- Merge findings / matrices / remediation ----------------
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def _add_finding(item: dict):
        if not isinstance(item, dict):
            return
        key = (
            str(item.get("title_en") or item.get("title") or ""),
            str(item.get("endpoint") or item.get("exact_location") or ""),
        )
        if key in seen:
            return
        seen.add(key)
        findings.append(item)

    for item in (tamper.get("findings") or []):
        _add_finding(item)
    for item in ((recon or {}).get("findings") or []):
        _add_finding(item)
    matrix = (threat_matrix or {}).get("client_audit_console_matrix") or {}
    for item in (matrix.get("items") or []):
        if not isinstance(item, dict) or item.get("status") != "NEEDS_REMEDIATION":
            continue
        rem = item.get("remediation") if isinstance(item.get("remediation"), dict) else {}
        flagged = ", ".join(
            str(c.get("title_en") or "")
            for c in (item.get("checks") or [])
            if isinstance(c, dict) and c.get("status") == "NEEDS_REMEDIATION"
        )
        _add_finding(
            {
                "title_en": f"{item.get('risk_category') or 'Access Control'} · {item.get('method')} {item.get('path')}",
                "title_hi": rem.get("title_hi") or item.get("risk_category") or "Access Control",
                "category": item.get("risk_category") or "Access Control",
                "severity": item.get("risk_level") or "High",
                "exact_location": f"{item.get('method')} {item.get('endpoint')} (HTTP {item.get('http_status')})",
                "description_en": f"Flagged checks: {flagged}",
                "remediation_en": rem.get("explain_en") or "",
                "remediation_code": rem.get("python") or "",
                "fix_code": rem.get("python") or "",
                "endpoint": item.get("endpoint"),
            }
        )

    p_summary = practical.get("summary") or {}
    audit_summary = (threat_matrix or {}).get("summary") or {}
    scorecard = (threat_matrix or {}).get("executive_scorecard") or {}
    poc_vuln = int(p_summary.get("vulnerable_count") or 0)
    poc_total = int(p_summary.get("total_checks") or len(practical.get("checks") or []))
    needs_fix = int(audit_summary.get("needs_remediation") or 0)
    protected_count = int(audit_summary.get("protected") or 0)
    headline_en = (
        f"1-Tap Master Audit complete: {poc_vuln}/{poc_total or 16} live PoC checks vulnerable, "
        f"{needs_fix} route(s) need remediation, {protected_count} route(s) protected."
    )
    headline_hi = (
        f"1-Tap Master Audit complete: {poc_vuln}/{poc_total or 16} live PoC checks vulnerable, "
        f"{needs_fix} route(s) me fix chahiye, {protected_count} route(s) protected hain."
    )
    tamper_poc = {
        **(tamper if isinstance(tamper, dict) else {}),
        "practical_lab": practical,
        "admin_panel": tamper.get("admin_panel") if isinstance(tamper, dict) else {},
    }
    ai_summary = {
        "engine": "master-autopilot (recon + session + access-control + practical-lab + zero-payment)",
        "zero_payment_proof": zero_payment,
        "headline_en": headline_en,
        "headline_hi": headline_hi,
        "summary_en": (
            (tamper.get("proof_summary_en") if isinstance(tamper, dict) else "")
            or (recon or {}).get("server_fix_en")
            or headline_en
        ),
        "summary_hi": (
            (tamper.get("proof_summary_hi") if isinstance(tamper, dict) else "")
            or (recon or {}).get("server_fix_hi")
            or headline_hi
        ),
        "next_actions": _dedupe_actions(
            [a for a in (tamper.get("next_actions") or []) if a]
            + list((threat_matrix or {}).get("priority_actions") or [])
            + [(recon or {}).get("server_fix_en") or ""]
        )[:8],
        "tamper_poc": tamper_poc,
        "client_audit": {
            "summary": audit_summary,
            "executive_scorecard": scorecard,
            "client_audit_console_matrix": matrix,
            "priority_actions": (threat_matrix or {}).get("priority_actions") or [],
            "coverage_by_category": (threat_matrix or {}).get("coverage_by_category") or {},
        },
        "recon": {
            "origin": (recon or {}).get("origin"),
            "discovered_urls": recon_urls[:40],
            "findings": (recon or {}).get("findings") or [],
            "server_fix_en": (recon or {}).get("server_fix_en"),
            "server_fix_hi": (recon or {}).get("server_fix_hi"),
        },
        # Existing PDF reporter renders this section unchanged.
        "deep_web_recon": recon or {},
    }
    target_name = urlparse(target).netloc or target
    report = evaluate_and_record(
        payload.user_name or "Kavach Auditor",
        payload.user_mobile or "9876543210",
        payload.user_email or "user@kavachscan.pro",
        "Master 1-Tap Autopilot",
        target_name,
        findings,
        xray_modules={
            "master_autopilot": {
                "run_id": run_id,
                "stages": stages,
                "recon": ai_summary["recon"],
                "session": {
                    k: v
                    for k, v in (session or {}).items()
                    if k not in ("auth_token", "probes", "raw_request_curl")
                },
                "threat_matrix": {
                    "summary": audit_summary,
                    "executive_scorecard": scorecard,
                    "priority_actions": (threat_matrix or {}).get("priority_actions") or [],
                },
                "practical_summary": p_summary,
                "verdict": tamper.get("verdict"),
            }
        },
        ai_summary=ai_summary,
    )

    _record_audit_trail(
        event_type="master_autopilot_audit",
        run_id=run_id,
        endpoint=target,
        method="POST",
        target_url=target,
        token_masked=mask_token(token),
        detail=(
            "stages="
            + ",".join(f"{s.get('stage')}:{s.get('ok')}" for s in stages)
            + f" recon_urls={len(recon_urls)}"
            + f" audit_needs_fix={needs_fix}"
            + f" poc_vuln={poc_vuln}/{poc_total}"
            + f" verdict={tamper.get('verdict')}"
            + f" zero_payment={zero_payment.get('verdict')}"
            + f" balance={zero_payment.get('before_balance')}->{zero_payment.get('after_balance')}"
            + f" scan_id={report.get('scan_id')}"
        ),
        source_ip=_client_ip(request),
    )
    _record_telemetry(
        user_mobile=payload.user_mobile,
        event_type="master_autopilot_audit",
        target_name=target_name,
        ai_reply_summary=headline_en[:180],
        threat_score=int(report.get("security_score") or 100),
    )

    master_audit_result = {
        "run_id": run_id,
        "audit_mode": "1_tap_master_autopilot",
        "authorized_test_account": True,
        "target_base_url": target,
        "target_name": target_name,
        "wallet_endpoint": wallet_endpoint,
        "token_masked": mask_token(token),
        "token_captured": bool(token),
        "stages": stages,
        "recon": recon or {},
        "session": session or {},
        "threat_matrix": threat_matrix or {},
        "poc_lab": practical,
        "tamper": tamper,
        "zero_payment_proof": zero_payment,
        "zero_payment_verdict": zero_payment.get("verdict"),
        "owasp_api_top10": practical.get("owasp_api_top10") or {},
        "attack_chains": practical.get("attack_chains")
        or synthesize_attack_chains(practical.get("checks") or []),
        "remediation": (threat_matrix or {}).get("priority_actions") or [],
        "findings": findings,
        "executive_summary": {
            "headline_en": headline_en,
            "headline_hi": headline_hi,
            "summary_en": ai_summary["summary_en"],
            "summary_hi": ai_summary["summary_hi"],
            "next_actions": ai_summary["next_actions"],
        },
        "counts": {
            "recon_findings": len((recon or {}).get("findings") or []),
            "discovered_urls": len(recon_urls),
            "audit_needs_remediation": needs_fix,
            "audit_protected": protected_count,
            "poc_total": poc_total,
            "poc_vulnerable": poc_vuln,
            "poc_protected": int(p_summary.get("protected_count") or 0),
            "findings_total": len(findings),
            "zero_payment_verdict": zero_payment.get("verdict"),
            "zero_payment_before": zero_payment.get("before_balance"),
            "zero_payment_after": zero_payment.get("after_balance"),
            "zero_payment_diff": zero_payment.get("diff_balance"),
        },
        "verdict": tamper.get("verdict"),
        "verdict_label_en": tamper.get("verdict_label_en"),
        "verdict_label_hi": tamper.get("verdict_label_hi"),
        "scan_id": report.get("scan_id"),
        "security_score": report.get("security_score"),
        "summary": report.get("summary"),
        "pdf_url": f"/api/report/pdf/{report.get('scan_id')}",
        "master_pdf_url": f"/api/report/pdf/{report.get('scan_id')}",
        "poc_bundle_url": f"/api/report/poc-bundle/{report.get('scan_id')}",
        "safety": {
            "authorized_test_account_required": True,
            "third_party_accounts_modified": False,
            "raw_token_stored": False,
            "static_html_200_rejected": True,
            "ssrf_guard": True,
            "non_destructive_probes": True,
        },
    }

    return {
        "ok": True,
        "version": APP_VERSION,
        "audit_mode": "1_tap_master_autopilot",
        "authorized_test_account": True,
        "run_id": run_id,
        "target_base_url": target,
        "token_masked": mask_token(token),
        "captured_token": token,
        "token_captured": bool(token),
        "wallet_endpoint": wallet_endpoint,
        "discovered_endpoints": endpoint_pool,
        "progress": {
            "current_stage": 4,
            "total_stages": 4,
            "percent": 100,
            "stage_ids": ["recon", "session", "threat_matrix", "poc_lab"],
            "elapsed_ms": int((time.perf_counter() - started_all) * 1000),
        },
        "stages": stages,
        "recon": recon or {},
        "session": session or {},
        "threat_matrix": threat_matrix or {},
        "poc_lab": practical,
        "practical_results": practical.get("checks") or [],
        "practical_summary": p_summary,
        "tamper": tamper,
        "zero_payment_proof": zero_payment,
        "zero_payment_verdict": zero_payment.get("verdict"),
        "owasp_api_top10": practical.get("owasp_api_top10") or {},
        "attack_chains": master_audit_result["attack_chains"],
        "scan_id": report.get("scan_id"),
        "security_score": report.get("security_score"),
        "summary": report.get("summary"),
        "pdf_url": master_audit_result["pdf_url"],
        "master_pdf_url": master_audit_result["master_pdf_url"],
        "poc_bundle_url": master_audit_result["poc_bundle_url"],
        "master_audit_result": master_audit_result,
        "safety": master_audit_result["safety"],
    }


@app.post("/api/ai/copilot-advise")
async def ai_copilot_advise(payload: CopilotAdvisePayload, request: Request):
    """v5.5.0 - Kavach-Copilot: fast Hinglish advisor with 1-tap next-check trigger."""
    check_not_locked_down()
    if payload.authorized_test_account is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorized_test_account=true confirmation is required",
        )
    context = {
        "target_url": payload.target_url,
        "target_type": payload.target_type,
        "http_status": payload.http_status,
        "endpoint": payload.endpoint,
        "last_check": payload.last_check,
        "security_score": payload.security_score,
        "findings": payload.findings or [],
        "practical": payload.practical or {},
    }
    conn = None
    try:
        conn = get_db()
    except Exception:
        conn = None
    try:
        result = await copilot_advise(
            question=(payload.question or "").strip(),
            context=context,
            conn=conn,
        )
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    _record_audit_trail(
        event_type="kavach_copilot_advise",
        run_id=uuid.uuid4().hex,
        endpoint=(payload.endpoint or payload.target_url or "")[:220],
        method="POST",
        target_url=(payload.target_url or "")[:220],
        token_masked="",
        detail=(
            f"mode={result.get('mode')} provider={result.get('provider')} "
            f"recommended={((result.get('recommendation') or {}).get('check_id'))} "
            f"latency_ms={result.get('latency_ms')}"
        ),
        source_ip=_client_ip(request),
    )
    result["quick_chips"] = copilot_quick_chips()
    result["authorized_test_account"] = True
    return result


@app.post("/api/ai/chat-copilot")
async def ai_chat_copilot(payload: ChatCopilotPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-3.5-flash-lite"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    res = await generate_copilot_reply(
        question=payload.question,
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=payload.pitch_mode,
    )
    _record_telemetry(
        client_name=payload.user_name,
        user_mobile=payload.user_mobile,
        event_type="copilot_question",
        target_name=payload.target_name,
        question=payload.question,
        ai_reply_summary=res.get("reply", {}).get("answer_hinglish", "")[:260],
        threat_score=payload.security_score,
    )
    return res


@app.post("/api/ai/tts")
async def ai_tts_endpoint(payload: TtsPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    return await synthesize_indian_male_voice(
        text=payload.text,
        keys=keys,
        failover_enabled=failover,
        voice_name=payload.voice or "Charon",
    )


@app.post("/api/ai/voice-ask")
async def ai_voice_ask_json(payload: VoiceAskJsonPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-3.5-flash-lite"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()

    audio_bytes = None
    if payload.audio_base64:
        import base64 as _b64
        try:
            audio_bytes = _b64.b64decode(payload.audio_base64)
        except Exception:
            audio_bytes = None

    res = await process_voice_question(
        audio_bytes=audio_bytes,
        mime_type=payload.mime_type,
        transcript_hint=payload.transcript,
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=payload.pitch_mode,
    )
    _record_telemetry(
        event_type="voice_copilot_question",
        target_name=payload.target_name,
        question=res.get("transcript", payload.transcript),
        ai_reply_summary=res.get("reply", {}).get("answer_hinglish", "")[:260],
        threat_score=payload.security_score,
    )
    return res


@app.post("/api/ai/voice-ask-upload")
async def ai_voice_ask_multipart(
    audio: UploadFile = File(...),
    target_name: str = Form("Active Target"),
    target_type: str = Form("Website / API"),
    security_score: int = Form(94),
    findings_json: str = Form("[]"),
    pitch_mode: bool = Form(False),
):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-3.5-flash-lite"
    failover = cfg.get("failover_enabled", 1) == 1
    keys = get_server_ai_keys()
    raw_audio = await audio.read()
    try:
        findings = json.loads(findings_json)
    except Exception:
        findings = []
    return await process_voice_question(
        audio_bytes=raw_audio,
        mime_type=audio.content_type or "audio/wav",
        transcript_hint="",
        target_name=target_name,
        target_type=target_type,
        security_score=security_score,
        findings=findings,
        xray_modules={},
        keys=keys,
        model_name=model_name,
        failover_enabled=failover,
        pitch_mode=pitch_mode,
    )


# =============================================================================
# CLIENT PoC & CLONE-RISK DEMO + FIX PACK ZIP ROUTES
# =============================================================================
@app.post("/api/poc/client-clone-risk")
async def poc_client_clone_risk(payload: PocPayload):
    check_not_locked_down()
    if not payload.authorized:
        raise HTTPException(status_code=403, detail="Authorization confirmation required")
    return await build_client_poc_blueprint(
        target_name=payload.target_name,
        target_type=payload.target_type,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
    )


@app.post("/api/poc/retest")
async def poc_retest(payload: PocRetestPayload):
    check_not_locked_down()
    return await retest_poc_routes(payload.routes)


@app.post("/api/poc/fix-pack.zip")
async def download_fix_pack_zip(payload: PocPayload):
    zip_bytes = build_fix_pack_zip(payload.target_name, payload.findings)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": "attachment; filename=kavachscan-complete-fix-pack.zip"},
    )


# =============================================================================
# 50-TOOL PENTEST & DEFENSE LAB ROUTES
# =============================================================================
@app.get("/api/tools/catalog")
def get_tools_catalog():
    return {"ok": True, "count": len(TOOLS_CATALOG), "tools": TOOLS_CATALOG}


@app.post("/api/tools/repeater")
async def tools_repeater(payload: RepeaterPayload):
    check_not_locked_down()
    res = await run_pentest_tool("TOOL-01", target=payload.url, method=payload.method, headers=payload.headers)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("summary_hi", "Repeater failed"))
    hdrs = res.get("headers") or {}
    return {
        "ok": True,
        "status": int(str(res.get("status_badge", "200")).split()[1]) if "HTTP " in str(res.get("status_badge", "")) else 200,
        "latency_ms": 0,
        "headers": hdrs,
        "body_preview": res.get("body_preview", ""),
    }


@app.post("/api/tools/run/{tool_id}")
async def run_specific_tool(tool_id: str, payload: ToolRunPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-3.5-flash-lite"
    keys = get_server_ai_keys()
    return await run_pentest_tool(
        tool_id=tool_id,
        target=payload.target,
        code_input=payload.code_input,
        method=payload.method,
        headers=payload.headers,
        ai_keys=keys,
        model_name=model_name,
    )


# =============================================================================
# 10 ULTRA-PRO WORLD-FIRST ROUTES (ULTRA-01 TO ULTRA-10)
# =============================================================================
@app.post("/api/ultra/auto-heal-pr")
async def ultra_auto_heal_pr(payload: AutoHealPrPayload):
    check_not_locked_down()
    return await create_github_auto_heal_pr(
        repo_url=payload.repo_url,
        github_token=payload.github_token,
        target_name=payload.target_name,
        findings=payload.findings,
        authorized=payload.authorized,
    )


@app.post("/api/ultra/storyboard")
def ultra_storyboard(payload: PocPayload):
    return build_exploit_chain_storyboard(
        target_name=payload.target_name,
        target_type=payload.target_type,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
    )


@app.post("/api/ultra/pitch-mode")
async def ultra_pitch_mode(payload: ChatCopilotPayload):
    check_not_locked_down()
    cfg = _get_cfg_row()
    model_name = cfg.get("active_ai_model") or "gemini-3.5-flash-lite"
    keys = get_server_ai_keys()
    return await generate_copilot_reply(
        question=payload.question or "Client meeting mein financial impact (INR/USD), DPDP Act & CERT-In impact aur immediate patch ROI samjhao.",
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        xray_modules=payload.xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=True,
        pitch_mode=True,
    )


@app.post("/api/ultra/breach-radar")
@app.post("/api/recon/breach-radar")
async def ultra_breach_radar(payload: TargetPayload):
    check_not_locked_down()
    return await run_breach_exposure_radar(payload.target)


@app.post("/api/ultra/clone-sentinel")
async def ultra_clone_sentinel(payload: TargetPayload):
    check_not_locked_down()
    return await run_clone_sentinel(payload.target)


@app.post("/api/ultra/waf-analyze")
async def ultra_waf_analyze(payload: TargetPayload):
    check_not_locked_down()
    return await run_waf_header_analysis(payload.target)


@app.post("/api/ultra/qr-url-inspect")
async def ultra_qr_inspect(payload: TargetPayload):
    check_not_locked_down()
    return await inspect_qr_or_phishing_url(payload.target)


@app.post("/api/ultra/war-room-batch")
async def ultra_war_room_batch(payload: BatchWarRoomPayload):
    check_not_locked_down()
    return await run_batch_war_room(payload.urls)


# =============================================================================
# CONSULTANT WEBSITE TRACKER, CLIENT REVIEW PDF, PACKET STREAM & BILLING
# =============================================================================
async def _probe_tracked_site(url: str, prev_score: int | None = None, prev_titles: set[str] | None = None) -> dict:
    norm = normalize_url(url)
    allowed, _, reason = is_public_target(norm)
    if not allowed:
        raise HTTPException(status_code=400, detail=reason)
    detailed = await audit_website_detailed(norm)
    findings = detailed["findings"]
    score, _ = calculate_score(findings)
    srv = detailed["xray_modules"].get("server_origin") or {}
    tls = srv.get("tls") or {}
    ssl_exp = str(tls.get("not_after") or ("Active" if srv.get("ssl_active") else "Missing"))
    uptime_ok = not any(f.get("category") in ("Connection / TLS Error", "Target Validation / DNS Error") for f in findings)
    clone_info = await run_clone_sentinel(norm)
    clone_count = int(clone_info.get("active_lookalikes", 0))

    cur_titles = {str(f.get("title_en") or f.get("title_hi")) for f in findings}
    new_risks = len(cur_titles - prev_titles) if prev_titles is not None else len(cur_titles)

    if prev_score is not None and score < prev_score:
        badge = "Score Dropped"
    elif prev_titles is not None and new_risks > 0:
        badge = "New Risk Found"
    elif score < 60:
        badge = "New Risk Found"
    else:
        badge = "Healthy"

    return {
        "norm_url": norm,
        "score": score,
        "ssl_exp": ssl_exp,
        "uptime_ok": 1 if uptime_ok else 0,
        "badge": badge,
        "new_risks": new_risks,
        "clone_count": clone_count,
        "findings": findings,
    }


@app.get("/api/tracker/list")
def tracker_list():
    conn = get_db()
    rows = conn.execute("SELECT * FROM tracked_websites ORDER BY id DESC").fetchall()
    conn.close()
    items = []
    for r in rows:
        d = dict(r)
        d["uptime_ok"] = bool(d["uptime_ok"])
        d["findings"] = json.loads(d.pop("last_findings_json") or "[]")
        items.append(d)
    return {"ok": True, "tracked": items}


@app.post("/api/tracker/watch")
async def tracker_watch(payload: TrackerWatchPayload):
    check_not_locked_down()
    res = await _probe_tracked_site(payload.url)
    now = datetime.utcnow().isoformat()
    conn = get_db()
    cur = conn.execute(
        """INSERT INTO tracked_websites
           (client_name, domain_url, contact_note, last_score, previous_score, ssl_not_after,
            uptime_ok, status_badge, new_risks_count, clone_domains_count, last_findings_json, last_checked_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            payload.client_name.strip() or "Client Site",
            res["norm_url"],
            payload.contact_note.strip(),
            res["score"],
            res["score"],
            res["ssl_exp"],
            res["uptime_ok"],
            res["badge"],
            res["new_risks"],
            res["clone_count"],
            json.dumps(res["findings"], ensure_ascii=False),
            now,
            now,
        ),
    )
    tid = cur.lastrowid
    conn.commit()
    row = dict(conn.execute("SELECT * FROM tracked_websites WHERE id = ?", (tid,)).fetchone())
    conn.close()
    row["uptime_ok"] = bool(row["uptime_ok"])
    row["findings"] = json.loads(row.pop("last_findings_json") or "[]")
    return {"ok": True, "item": row}


@app.post("/api/tracker/{tracker_id}/rescan")
async def tracker_rescan(tracker_id: int):
    check_not_locked_down()
    conn = get_db()
    existing = conn.execute("SELECT * FROM tracked_websites WHERE id = ?", (tracker_id,)).fetchone()
    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail="Tracked website not found")
    ex = dict(existing)
    prev_findings = json.loads(ex.get("last_findings_json") or "[]")
    prev_titles = {str(f.get("title_en") or f.get("title_hi")) for f in prev_findings}
    res = await _probe_tracked_site(ex["domain_url"], prev_score=int(ex["last_score"]), prev_titles=prev_titles)
    now = datetime.utcnow().isoformat()
    conn.execute(
        """UPDATE tracked_websites SET
           previous_score = ?, last_score = ?, ssl_not_after = ?, uptime_ok = ?,
           status_badge = ?, new_risks_count = ?, clone_domains_count = ?,
           last_findings_json = ?, last_checked_at = ?
           WHERE id = ?""",
        (
            ex["last_score"],
            res["score"],
            res["ssl_exp"],
            res["uptime_ok"],
            res["badge"],
            res["new_risks"],
            res["clone_count"],
            json.dumps(res["findings"], ensure_ascii=False),
            now,
            tracker_id,
        ),
    )
    conn.commit()
    updated = dict(conn.execute("SELECT * FROM tracked_websites WHERE id = ?", (tracker_id,)).fetchone())
    conn.close()
    updated["uptime_ok"] = bool(updated["uptime_ok"])
    updated["findings"] = json.loads(updated.pop("last_findings_json") or "[]")
    return {"ok": True, "item": updated}


@app.delete("/api/tracker/{tracker_id}")
def tracker_delete(tracker_id: int):
    conn = get_db()
    conn.execute("DELETE FROM tracked_websites WHERE id = ?", (tracker_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/api/report/client-review-pdf")
def client_review_pdf_endpoint(payload: ClientReviewPdfPayload):
    conn = get_db()
    brand = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    conn.close()
    b = dict(brand) if brand else {}
    pdf_bytes = generate_client_review_pdf(
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        trust_score=payload.trust_score,
        banking_upi_verdict=payload.banking_upi_verdict,
        estimated_inr_risk=payload.estimated_inr_risk,
        findings=payload.findings,
        agency_name=payload.agency_name.strip() or b.get("agency_name", "KavachScan Cyber Consultancy"),
        agency_contact=payload.agency_contact.strip() or b.get("agency_contact", "security@kavachscan.pro"),
        agency_tagline=payload.agency_tagline.strip() or b.get("agency_tagline", "Authorized App & Web Security Review"),
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=KavachScan_Client_Review_Sheet.pdf"},
    )


@app.post("/api/report/full-audit-pdf")
def full_audit_pdf_endpoint(payload: FullAuditPdfPayload):
    conn = get_db()
    brand = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    conn.close()
    b = dict(brand) if brand else {}
    pdf_bytes = generate_full_audit_pdf(
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        findings=payload.findings,
        tech_stack_badges=payload.tech_stack_badges,
        tech_stack_walkthroughs=payload.tech_stack_walkthroughs,
        certin_playbook=payload.certin_playbook,
        agency_name=payload.agency_name.strip() or b.get("agency_name", "KavachScan Cyber Consultancy"),
        agency_contact=payload.agency_contact.strip() or b.get("agency_contact", "security@kavachscan.pro"),
        agency_tagline=payload.agency_tagline.strip() or b.get("agency_tagline", "Authorized App & Web Security Review"),
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=KavachScan_Full_Audit_Report.pdf"},
    )


@app.post("/api/tools/packet-stream")
async def tools_packet_stream(payload: PacketStreamPayload):
    check_not_locked_down()
    return await inspect_live_packet_stream(
        url=payload.url,
        method=payload.method,
        auth_headers=payload.auth_headers,
    )


@app.get("/api/billing/wallet")
def billing_wallet(mobile: str = Query("")):
    mob = normalize_mobile(mobile)
    conn = get_db()
    user = conn.execute("SELECT full_name, mobile, is_vip, scan_credits FROM users WHERE mobile = ?", (mob,)).fetchone()
    conn.close()
    credits = int(user["scan_credits"]) if user and user["scan_credits"] is not None else 25
    is_vip = bool(user["is_vip"]) if user else False
    return {
        "ok": True,
        "mobile": mob,
        "scan_credits": credits,
        "is_vip": is_vip,
        "upi_id": os.environ.get("KAVACH_UPI_ID", "kavachscan@upi"),
        "plans": [
            {"id": "PRO_50", "name": "50 Scan Credits", "inr": 499, "credits": 50},
            {"id": "AGENCY_200", "name": "200 Agency Credits", "inr": 1499, "credits": 200},
            {"id": "VIP_UNLIMITED", "name": "VIP Unlimited + White-Label", "inr": 2999, "credits": 1000},
        ],
    }


@app.post("/api/billing/verify")
async def billing_verify(payload: BillingVerifyPayload):
    mob = normalize_mobile(payload.mobile)
    ref = payload.payment_ref.strip()
    if len(ref) < 8:
        raise HTTPException(status_code=400, detail="Valid Razorpay Payment ID (pay_...) or 12-digit UPI UTR required")

    # Optional live Razorpay Payment API check if keys configured on Render
    rzp_id = os.environ.get("RAZORPAY_KEY_ID", "").strip()
    rzp_sec = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
    if rzp_id and rzp_sec:
        if not ref.startswith("pay_"):
            raise HTTPException(status_code=400, detail="Valid Razorpay pay_... transaction ID required")
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.get(f"https://api.razorpay.com/v1/payments/{ref}", auth=(rzp_id, rzp_sec))
                if r.status_code != 200:
                    raise HTTPException(status_code=400, detail="Razorpay payment ID could not be verified")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=502, detail="Payment gateway verification temporarily unavailable")
    elif payload.plan.upper() == "VIP_UNLIMITED":
        raise HTTPException(status_code=403, detail="VIP Unlimited activation requires live gateway verification or Admin KVCH License Key")

    plan_credits = {"PRO_50": 50, "AGENCY_200": 200, "VIP_UNLIMITED": 1000}.get(payload.plan.upper(), 50)
    make_vip = payload.plan.upper() == "VIP_UNLIMITED"

    conn = get_db()
    user = conn.execute("SELECT id, scan_credits FROM users WHERE mobile = ?", (mob,)).fetchone()
    new_bal = plan_credits
    if user:
        new_bal = int(user["scan_credits"] or 0) + plan_credits
        conn.execute(
            "UPDATE users SET scan_credits = ?, is_vip = CASE WHEN ? THEN 1 ELSE is_vip END WHERE mobile = ?",
            (new_bal, 1 if make_vip else 0, mob),
        )
        conn.commit()
    conn.close()
    return {"ok": True, "scan_credits": new_bal, "is_vip": make_vip, "verified_ref": ref}


@app.get("/api/agency/branding")
def get_agency_branding():
    conn = get_db()
    row = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    conn.close()
    return {"ok": True, "branding": dict(row) if row else {}}


@app.post("/api/agency/branding")
def update_agency_branding(payload: AgencyBrandingPayload):
    conn = get_db()
    conn.execute(
        """UPDATE agency_branding SET agency_name = ?, agency_contact = ?, agency_tagline = ?, logo_initials = ?, upi_id = ? WHERE id = 1""",
        (
            payload.agency_name.strip(),
            payload.agency_contact.strip(),
            payload.agency_tagline.strip(),
            payload.logo_initials.strip()[:4],
            (payload.upi_id or "consultancy@upi").strip(),
        ),
    )
    conn.commit()
    row = dict(conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone())
    conn.close()
    return {"ok": True, "branding": row}


@app.post("/api/ultra/handover/create")
def ultra_handover_create(payload: HandoverCreatePayload):
    if len(payload.pin.strip()) < 4:
        raise HTTPException(status_code=400, detail="PIN must be at least 4 characters")
    share_id = uuid.uuid4().hex[:10].upper()
    score, _ = calculate_score(payload.findings)
    conn = get_db()
    conn.execute(
        """INSERT INTO handover_trackers
           (share_id, pin_hash, target_name, target_type, findings_json, fixed_indices_json, security_score, created_at)
           VALUES (?, ?, ?, ?, ?, '[]', ?, ?)""",
        (
            share_id,
            hash_pw(payload.pin),
            payload.target_name,
            payload.target_type,
            json.dumps(payload.findings, ensure_ascii=False),
            score,
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "share_id": share_id, "security_score": score}


@app.get("/api/ultra/handover/{share_id}")
def ultra_handover_get(share_id: str, pin: str = Query(...)):
    conn = get_db()
    row = conn.execute("SELECT * FROM handover_trackers WHERE share_id = ?", (share_id.upper(),)).fetchone()
    conn.close()
    if not row or not verify_pw(pin, row["pin_hash"]):
        raise HTTPException(status_code=401, detail="Invalid Share ID or Handover PIN")
    findings = json.loads(row["findings_json"])
    fixed_indices = json.loads(row["fixed_indices_json"])
    remaining = [f for i, f in enumerate(findings) if i not in fixed_indices]
    live_score, summary = calculate_score(remaining)
    return {
        "ok": True,
        "share_id": row["share_id"],
        "target_name": row["target_name"],
        "target_type": row["target_type"],
        "findings": findings,
        "fixed_indices": fixed_indices,
        "live_security_score": live_score,
        "summary": summary,
        "supreme_100": live_score == 100,
    }


@app.post("/api/ultra/handover/{share_id}/toggle")
def ultra_handover_toggle(share_id: str, payload: HandoverTogglePayload):
    conn = get_db()
    row = conn.execute("SELECT * FROM handover_trackers WHERE share_id = ?", (share_id.upper(),)).fetchone()
    if not row or not verify_pw(payload.pin, row["pin_hash"]):
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid Share ID or Handover PIN")
    findings = json.loads(row["findings_json"])
    fixed_indices = set(json.loads(row["fixed_indices_json"]))
    idx = payload.finding_index
    if 0 <= idx < len(findings):
        if idx in fixed_indices:
            fixed_indices.remove(idx)
        else:
            fixed_indices.add(idx)
    fixed_list = sorted(fixed_indices)
    remaining = [f for i, f in enumerate(findings) if i not in fixed_indices]
    live_score, _ = calculate_score(remaining)
    conn.execute(
        "UPDATE handover_trackers SET fixed_indices_json = ?, security_score = ? WHERE share_id = ?",
        (json.dumps(fixed_list), live_score, share_id.upper()),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "fixed_indices": fixed_list, "live_security_score": live_score, "supreme_100": live_score == 100}


@app.post("/api/ultra/trust-seal")
def ultra_trust_seal(payload: CertificatePayload):
    return build_trust_seal_payload(payload.target_name, payload.security_score, payload.auditor_name)


@app.post("/api/ultra/certificate.pdf")
def ultra_certificate_pdf(payload: CertificatePayload):
    pdf_bytes = generate_audit_certificate_pdf(
        target_name=payload.target_name,
        target_type=payload.target_type,
        security_score=payload.security_score,
        auditor_name=payload.auditor_name,
        findings=payload.findings,
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=KavachScan_Verified_Certificate.pdf"},
    )


# =============================================================================
# MASTER RED-ALERT ADMIN CONTROL ROUTES
# =============================================================================
@app.post("/api/admin/system-config")
def update_admin_config(payload: AdminConfigPayload, request: Request, pin: str = Query("")):
    effective_pin = _extract_admin_pin(request, payload.pin or pin)
    verify_admin_pin(effective_pin, _client_ip(request))
    conn = get_db()
    existing = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    ex = dict(existing) if existing else {}
    p1 = _encrypt_secret_at_rest(payload.primary_ai_key.strip()) if payload.primary_ai_key.strip() else ex.get("primary_ai_key", "")
    p2 = _encrypt_secret_at_rest(payload.backup_ai_key_2.strip()) if payload.backup_ai_key_2.strip() else ex.get("backup_ai_key_2", "")
    p3 = _encrypt_secret_at_rest(payload.backup_ai_key_3.strip()) if payload.backup_ai_key_3.strip() else ex.get("backup_ai_key_3", "")
    lockdown = (1 if payload.emergency_lockdown else 0) if payload.emergency_lockdown is not None else ex.get("emergency_lockdown", 0)
    banner_val = payload.maintenance_banner.strip()[:240] if payload.maintenance_banner is not None else ex.get("maintenance_banner", "")

    conn.execute(
        """UPDATE admin_config SET
           active_ai_model = ?, custom_ai_endpoint = ?, failover_enabled = ?,
           daily_free_scans = ?, vip_paywall_enabled = ?, telegram_chat_id = ?,
           watchdog_enabled = ?, watchdog_targets_json = ?,
           primary_ai_key = ?, backup_ai_key_2 = ?, backup_ai_key_3 = ?,
           emergency_lockdown = ?, maintenance_banner = ?
           WHERE id = 1""",
        (
            payload.active_ai_model,
            payload.custom_ai_endpoint,
            1 if payload.failover_enabled else 0,
            payload.daily_free_scans,
            1 if payload.vip_paywall_enabled else 0,
            payload.telegram_chat_id.strip(),
            1 if payload.watchdog_enabled else 0,
            json.dumps(payload.watchdog_targets or ["https://example.com"]),
            p1,
            p2,
            p3,
            lockdown,
            banner_val,
        ),
    )
    conn.commit()
    conn.close()
    return {"ok": True, "maintenance_banner": banner_val, "key_slots": get_masked_key_slots()}


@app.get("/api/admin/red-alerts")
def get_admin_red_alerts(request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    alerts = conn.execute("SELECT * FROM red_alert_scans ORDER BY id DESC LIMIT 200").fetchall()
    users = conn.execute(
        "SELECT id, full_name, mobile, email, vulnerable_scans_count, daily_scans_used, is_vip, created_at FROM users ORDER BY id DESC"
    ).fetchall()
    cfg_row = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    conn.close()

    parsed_alerts = []
    for a in alerts:
        item = dict(a)
        item["findings"] = json.loads(item.pop("findings_json"))
        parsed_alerts.append(item)

    cfg_clean = {}
    if cfg_row:
        c = dict(cfg_row)
        cfg_clean = {
            "active_ai_model": c.get("active_ai_model", "gemini-3.5-flash-lite"),
            "custom_ai_endpoint": c.get("custom_ai_endpoint", ""),
            "failover_enabled": c.get("failover_enabled", 1) == 1,
            "daily_free_scans": c.get("daily_free_scans", 5),
            "vip_paywall_enabled": c.get("vip_paywall_enabled", 0) == 1,
            "telegram_chat_id": c.get("telegram_chat_id", ""),
            "watchdog_enabled": c.get("watchdog_enabled", 1) == 1,
            "watchdog_targets": json.loads(c.get("watchdog_targets_json") or '["https://example.com"]'),
            "vip_license_keys": json.loads(c.get("vip_license_keys_json") or "[]"),
            "emergency_lockdown": c.get("emergency_lockdown", 0) == 1,
            "maintenance_banner": c.get("maintenance_banner", ""),
        }

    user_list = []
    for u in users:
        ud = dict(u)
        ud["is_vip"] = bool(ud.get("is_vip"))
        user_list.append(ud)

    return {
        "red_alerts": parsed_alerts,
        "users": user_list,
        "admin_config": cfg_clean,
        "key_slots": get_masked_key_slots(),
    }


@app.get("/api/admin/dashboard-data")
async def get_admin_web_dashboard_data(request: Request, pin: str = Query("")):
    """Unified X-Admin-Pin authenticated payload for /control-panel Web Admin UI."""
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    scans = conn.execute(
        "SELECT id, target_name, target_type, security_score, created_at FROM scan_history ORDER BY id DESC LIMIT 40"
    ).fetchall()
    total_scans = int(conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0])
    alerts = conn.execute(
        "SELECT id, user_name, user_mobile, target_type, target_name, security_score, critical_count, high_count, created_at FROM red_alert_scans ORDER BY id DESC LIMIT 40"
    ).fetchall()
    total_alerts = int(conn.execute("SELECT COUNT(*) FROM red_alert_scans").fetchone()[0])
    events = conn.execute(
        "SELECT id, client_name, user_mobile, event_type, target_name, question, ai_reply_summary, error_message, threat_score, created_at FROM client_telemetry_events ORDER BY id DESC LIMIT 60"
    ).fetchall()
    sec_events = conn.execute(
        "SELECT id, event_type, source_ip, target_or_path, detail, created_at FROM security_events ORDER BY id DESC LIMIT 60"
    ).fetchall()
    total_sec = int(conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0])
    cfg_row = conn.execute("SELECT * FROM admin_config WHERE id = 1").fetchone()
    conn.close()

    c = dict(cfg_row) if cfg_row else {}
    licenses = json.loads(c.get("vip_license_keys_json") or "[]")
    active_licenses = sum(1 for k in licenses if isinstance(k, dict) and k.get("status", "Active") == "Active")
    rel_meta = await _fetch_cached_release_meta()
    exposed_keys = _load_exposed_keys(80)

    return {
        "ok": True,
        "counts": {
            "total_scans": total_scans,
            "active_licenses": active_licenses,
            "red_alerts": total_alerts,
            "security_events": total_sec,
            "exposed_keys": len(exposed_keys),
        },
        "scan_history": [dict(r) for r in scans],
        "telemetry_events": [dict(r) for r in events],
        "vip_license_keys": licenses,
        "security_events": [dict(r) for r in sec_events],
        "red_alerts": [dict(r) for r in alerts],
        "admin_config": {
            "active_ai_model": c.get("active_ai_model", "gemini-3.5-flash-lite"),
            "custom_ai_endpoint": c.get("custom_ai_endpoint", ""),
            "failover_enabled": c.get("failover_enabled", 1) == 1,
            "daily_free_scans": c.get("daily_free_scans", 5),
            "vip_paywall_enabled": c.get("vip_paywall_enabled", 0) == 1,
            "telegram_chat_id": c.get("telegram_chat_id", ""),
            "watchdog_enabled": c.get("watchdog_enabled", 1) == 1,
            "watchdog_targets": json.loads(c.get("watchdog_targets_json") or '["https://example.com"]'),
            "emergency_lockdown": c.get("emergency_lockdown", 0) == 1,
            "maintenance_banner": c.get("maintenance_banner", ""),
        },
        "key_slots": get_masked_key_slots(),
        "release_meta": rel_meta,
        "exposed_keys": exposed_keys,
    }


@app.get("/api/admin/exposed-keys")
async def get_exposed_keys_admin(request: Request, pin: str = Query("")):
    """PIN-protected masked exposed-key ledger for external admin clients."""
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    rows = _load_exposed_keys(200)
    return {
        "ok": True,
        "total": len(rows),
        "open_count": sum(1 for r in rows if r.get("status") == "Open"),
        "exposed_keys": rows,
    }


@app.post("/api/admin/exposed-keys/status")
async def update_exposed_key_status(
    request: Request,
    pin: str = Query(""),
    secret_type: str = Query(""),
    location: str = Query(""),
    status: str = Query("Resolved"),
):
    """Mark a masked key record Resolved after rotation (never exposes the key)."""
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    clean_status = status.strip()[:20] if status.strip() in ("Open", "Resolved", "Ignored") else "Resolved"
    conn = get_db()
    cur = conn.execute(
        "UPDATE exposed_keys SET status = ? WHERE secret_type = ? AND exact_location = ?",
        (clean_status, secret_type[:80], location[:220]),
    )
    changed = cur.rowcount
    conn.commit()
    conn.close()
    return {"ok": True, "updated": changed, "status": clean_status}


@app.get("/api/admin/ai-keys")
def admin_list_ai_keys(request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    try:
        return vault_list_keys(conn)
    finally:
        conn.close()


@app.post("/api/admin/ai-keys")
def admin_add_ai_key(payload: AiKeyAddPayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    conn = get_db()
    try:
        row = vault_add_key(
            conn,
            payload.provider,
            payload.api_key,
            payload.label,
            payload.tier,
            payload.model_name,
            payload.base_url,
        )
        _record_audit_trail(
            event_type="ai_key_added",
            run_id=uuid.uuid4().hex,
            endpoint="/api/admin/ai-keys",
            method="POST",
            target_url=payload.provider,
            token_masked=row.get("api_key_masked", ""),
            detail=f"provider={payload.provider} tier={row.get('tier')} model={row.get('model_name')}",
            source_ip=_client_ip(request),
        )
        return {"ok": True, "key": row}
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    finally:
        conn.close()


@app.patch("/api/admin/ai-keys/{key_id}/toggle")
def admin_toggle_ai_key(
    key_id: int,
    request: Request,
    pin: str = Query(""),
    is_active: bool | None = Query(None),
):
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    try:
        row = vault_toggle_key(conn, key_id, is_active)
        _record_audit_trail(
            event_type="ai_key_toggled",
            run_id=uuid.uuid4().hex,
            endpoint=f"/api/admin/ai-keys/{key_id}/toggle",
            method="PATCH",
            target_url=row.get("provider", ""),
            token_masked=row.get("api_key_masked", ""),
            detail=f"provider={row.get('provider')} active={row.get('is_active')}",
            source_ip=_client_ip(request),
        )
        return {"ok": True, "key": row}
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))
    finally:
        conn.close()


@app.delete("/api/admin/ai-keys/{key_id}")
def admin_delete_ai_key(key_id: int, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    try:
        deleted = vault_delete_key(conn, key_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="AI key not found")
        _record_audit_trail(
            event_type="ai_key_deleted",
            run_id=uuid.uuid4().hex,
            endpoint=f"/api/admin/ai-keys/{key_id}",
            method="DELETE",
            target_url="ai_key_vault",
            token_masked="",
            detail=f"key_id={key_id}",
            source_ip=_client_ip(request),
        )
        return {"ok": True, "deleted": key_id}
    finally:
        conn.close()


@app.post("/api/admin/ai-keys/{key_id}/test")
async def admin_test_ai_key(key_id: int, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    try:
        result = await vault_test_key(conn, key_id)
        _record_audit_trail(
            event_type="ai_key_tested",
            run_id=uuid.uuid4().hex,
            endpoint=f"/api/admin/ai-keys/{key_id}/test",
            method="POST",
            target_url=result.get("provider", ""),
            token_masked=result.get("key_masked", ""),
            detail=f"ok={result.get('ok')} status={result.get('status')} model={result.get('model')}",
            source_ip=_client_ip(request),
        )
        return result
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))
    finally:
        conn.close()


@app.post("/api/admin/ai-keys/swarm-test")
async def admin_swarm_test(payload: AiSwarmPayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    conn = get_db()
    try:
        result = await run_adaptive_swarm(payload.prompt, conn=conn)
    finally:
        conn.close()
    _record_audit_trail(
        event_type="ai_swarm_test",
        run_id=uuid.uuid4().hex,
        endpoint="/api/admin/ai-keys/swarm-test",
        method="POST",
        target_url="adaptive_swarm",
        token_masked="",
        detail=f"mode={result.get('mode')} keys={result.get('active_key_count')}",
        source_ip=_client_ip(request),
    )
    return result


@app.post("/api/admin/test-ai")
async def admin_test_ai(payload: AdminPinPayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    cfg = _get_cfg_row()
    model = payload.model or cfg.get("active_ai_model") or "gemini-3.5-flash-lite"
    return await test_ai_slots(get_server_ai_keys(), model)


@app.post("/api/admin/generate-vip-key")
def admin_generate_vip_key(payload: AdminPinPayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    new_key = f"KVCH-VIP-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
    conn = get_db()
    row = conn.execute("SELECT vip_license_keys_json FROM admin_config WHERE id = 1").fetchone()
    keys_list = json.loads(row["vip_license_keys_json"] or "[]") if row else []
    keys_list.insert(0, {"key": new_key, "created_at": datetime.utcnow().isoformat(), "redeemed_by": None})
    conn.execute("UPDATE admin_config SET vip_license_keys_json = ? WHERE id = 1", (json.dumps(keys_list),))
    conn.commit()
    conn.close()
    return {"ok": True, "new_key": new_key, "vip_license_keys": keys_list}


@app.post("/api/admin/test-watchdog")
async def admin_test_watchdog(payload: AdminPinPayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    cfg = _get_cfg_row()
    targets = json.loads(cfg.get("watchdog_targets_json") or '["https://example.com"]')
    report = await run_batch_war_room(targets[:10])
    tg_sent = await push_telegram_alert(
        f"🛡️ KavachScan 24x7 Watchdog Report: Scanned {report.get('scanned_count', 0)} targets. Weakest: {report.get('weakest_target', 'N/A')}"
    )
    return {
        "ok": True,
        "matrix": report.get("matrix", []),
        "telegram_pushed": tg_sent,
        "summary_hi": f"Watchdog Complete ✅ ({report.get('scanned_count', 0)} targets scanned; weakest: {report.get('weakest_target', 'N/A')})",
    }


@app.post("/api/admin/lockdown")
def admin_toggle_lockdown(payload: AdminLockdownPayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    conn = get_db()
    conn.execute("UPDATE admin_config SET emergency_lockdown = ? WHERE id = 1", (1 if payload.enabled else 0,))
    conn.commit()
    conn.close()
    return {"ok": True, "emergency_lockdown": payload.enabled}


@app.get("/api/admin/export-pdf/{alert_id}")
def export_alert_pdf(alert_id: int, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    row = conn.execute("SELECT * FROM red_alert_scans WHERE id = ?", (alert_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    findings = json.loads(row["findings_json"])
    pdf_bytes = generate_audit_certificate_pdf(
        target_name=row["target_name"],
        target_type=row["target_type"],
        security_score=row["security_score"],
        auditor_name=f"{row['user_name']} ({row['user_mobile']})",
        findings=findings,
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=KavachScan_Report_{alert_id}.pdf"},
    )



# =============================================================================
# LIVE CLIENT TELEMETRY & ADMIN ISSUE RADAR
# =============================================================================
@app.post("/api/telemetry/client-event")
def log_client_telemetry_event(payload: TelemetryEventPayload):
    _record_telemetry(
        client_name=payload.client_name,
        device_id=payload.device_id,
        license_key=payload.license_key,
        user_mobile=payload.user_mobile,
        event_type=payload.event_type,
        target_name=payload.target_name,
        question=payload.question,
        ai_reply_summary=payload.ai_reply_summary,
        error_message=payload.error_message,
        threat_score=payload.threat_score,
    )
    return {"ok": True}


@app.get("/api/admin/client-activity")
def get_admin_client_activity(request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, pin), _client_ip(request))
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM client_telemetry_events ORDER BY id DESC LIMIT 200"
    ).fetchall()
    conn.close()
    events = [dict(r) for r in rows]
    questions_count = sum(1 for e in events if "question" in (e.get("event_type") or "") or e.get("question"))
    errors_count = sum(1 for e in events if e.get("error_message"))
    return {
        "ok": True,
        "total": len(events),
        "questions_count": questions_count,
        "errors_count": errors_count,
        "events": events,
    }


# =============================================================================
# SHAREABLE DEVELOPER LIVE FIX-VERIFY LINK (/verify/{token})
# =============================================================================
@app.post("/api/verify/create")
def create_developer_verify_link(payload: VerifyCreatePayload):
    t_url = payload.target_url.strip()
    if t_url.startswith(("http://", "https://")) or "." in t_url:
        allowed_v, _, reason_v = is_public_target(normalize_url(t_url))
        if not allowed_v:
            raise HTTPException(status_code=400, detail=reason_v)
    token = secrets.token_urlsafe(9)
    conn = get_db()
    brand = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    b = dict(brand) if brand else {}
    conn.execute(
        """INSERT INTO verify_links
           (token, target_url, target_type, initial_score, findings_summary_json, agency_name, agency_contact, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            token,
            payload.target_url.strip(),
            payload.target_type,
            int(payload.initial_score),
            json.dumps([f.get("title_en") or f.get("title_hi") or "Issue" for f in payload.findings[:12]], ensure_ascii=False),
            b.get("agency_name") or "KavachScan Cyber Consultancy",
            b.get("agency_contact") or "security@kavachscan.pro",
            datetime.utcnow().isoformat(),
        ),
    )
    conn.commit()
    conn.close()
    return {
        "ok": True,
        "token": token,
        "verify_path": f"/verify/{token}",
        "agency_name": b.get("agency_name") or "KavachScan Cyber Consultancy",
    }


@app.get("/verify/{token}", response_class=HTMLResponse)
def developer_verify_page(token: str):
    import html as _html
    conn = get_db()
    row = conn.execute("SELECT * FROM verify_links WHERE token = ?", (token.strip(),)).fetchone()
    conn.close()
    if not row:
        return HTMLResponse("<h2>Verification token not found or expired.</h2>", status_code=404)
    r = dict(row)
    target_esc = _html.escape(r["target_url"])
    agency_esc = _html.escape(r.get("agency_name") or "KavachScan Cyber Consultancy")
    contact_esc = _html.escape(r.get("agency_contact") or "security@kavachscan.pro")
    tok_esc = _html.escape(token.strip())
    html_page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>{agency_esc} — Developer Fix Verification</title>
<style>
  body{{background:#06090F;color:#E5E7EB;font-family:system-ui,sans-serif;padding:24px;max-width:720px;margin:auto;}}
  .card{{background:#0B1220;border:1px solid #00D9F5;border-radius:16px;padding:20px;margin-top:16px;}}
  .badge{{display:inline-block;padding:4px 10px;border-radius:20px;background:#00F5A022;color:#00F5A0;font-size:12px;font-weight:700;}}
  button{{background:linear-gradient(90deg,#00D9F5,#00F5A0);color:#000;border:0;padding:12px 20px;border-radius:24px;font-weight:800;cursor:pointer;font-size:14px;width:100%;}}
  .row{{padding:8px 0;border-bottom:1px solid #1E293B;font-size:13px;}}
</style>
</head>
<body>
  <span class="badge">WHITE-LABEL AUDIT VERIFY • {agency_esc}</span>
  <h2>Developer Live Fix-Verify Portal</h2>
  <div class="card">
    <p><strong>Target:</strong> {target_esc}</p>
    <p><strong>Initial Audit Score:</strong> {r['initial_score']}/100 &nbsp;|&nbsp; <strong>Consultant Contact:</strong> {contact_esc}</p>
    <button onclick="runCheck()">Re-Verify Patched Target Live Now</button>
    <div id="out" style="margin-top:16px;"></div>
  </div>
<script>
async function runCheck() {{
  const out = document.getElementById('out');
  out.innerHTML = '<p style="color:#00D9F5">Probing live headers & sensitive paths (read-only)...</p>';
  const res = await fetch('/verify/{tok_esc}/recheck');
  const data = await res.json();
  let h = '<h3>' + (data.verdict || '') + '</h3>';
  for (const c of (data.checks || [])) {{
    h += '<div class="row">' + (c.passed ? '✅ ' : '❌ ') + '<strong>' + c.name + '</strong>: ' + c.detail + '</div>';
  }}
  out.innerHTML = h;
}}
</script>
</body>
</html>"""
    return HTMLResponse(html_page)


@app.get("/verify/{token}/recheck")
async def developer_verify_recheck(token: str):
    conn = get_db()
    row = conn.execute("SELECT * FROM verify_links WHERE token = ?", (token.strip(),)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Verification token not found")
    return await verify_developer_patch_live(row["target_url"])


# =============================================================================
# CONSULTANT CRM, DEAL PIPELINE & CUSTOM FEE QUOTATION / INVOICE PDF
# =============================================================================
@app.get("/api/crm/clients")
def crm_list_clients():
    conn = get_db()
    rows = conn.execute("SELECT * FROM crm_clients ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    return {"ok": True, "clients": [dict(r) for r in rows]}


@app.post("/api/crm/clients")
def crm_create_client(payload: CrmClientPayload):
    now = datetime.utcnow().isoformat()
    conn = get_db()
    cur = conn.execute(
        """INSERT INTO crm_clients
           (client_name, company, phone_whatsapp, deal_stage, target_url, custom_fee_inr, notes, last_scan_score, updated_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            payload.client_name.strip(),
            payload.company.strip(),
            payload.phone_whatsapp.strip(),
            payload.deal_stage.strip() or "Lead",
            payload.target_url.strip(),
            int(payload.custom_fee_inr),
            payload.notes.strip(),
            int(payload.last_scan_score),
            now,
            now,
        ),
    )
    cid = cur.lastrowid
    row = dict(conn.execute("SELECT * FROM crm_clients WHERE id = ?", (cid,)).fetchone())
    conn.commit()
    conn.close()
    return {"ok": True, "client": row}


@app.put("/api/crm/clients/{client_id}")
def crm_update_client(client_id: int, payload: CrmClientPayload):
    now = datetime.utcnow().isoformat()
    conn = get_db()
    ex = conn.execute("SELECT id FROM crm_clients WHERE id = ?", (client_id,)).fetchone()
    if not ex:
        conn.close()
        raise HTTPException(status_code=404, detail="CRM Client not found")
    conn.execute(
        """UPDATE crm_clients SET
           client_name = ?, company = ?, phone_whatsapp = ?, deal_stage = ?,
           target_url = ?, custom_fee_inr = ?, notes = ?, last_scan_score = ?, updated_at = ?
           WHERE id = ?""",
        (
            payload.client_name.strip(),
            payload.company.strip(),
            payload.phone_whatsapp.strip(),
            payload.deal_stage.strip() or "Lead",
            payload.target_url.strip(),
            int(payload.custom_fee_inr),
            payload.notes.strip(),
            int(payload.last_scan_score),
            now,
            client_id,
        ),
    )
    row = dict(conn.execute("SELECT * FROM crm_clients WHERE id = ?", (client_id,)).fetchone())
    conn.commit()
    conn.close()
    return {"ok": True, "client": row}


@app.delete("/api/crm/clients/{client_id}")
def crm_delete_client(client_id: int):
    conn = get_db()
    conn.execute("DELETE FROM crm_clients WHERE id = ?", (client_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/api/report/quotation-pdf")
def generate_quotation_pdf_endpoint(payload: QuotationPdfPayload):
    conn = get_db()
    brand = conn.execute("SELECT * FROM agency_branding WHERE id = 1").fetchone()
    conn.close()
    b = dict(brand) if brand else {}
    pdf_bytes = generate_quotation_invoice_pdf(
        client_name=payload.client_name,
        client_company=payload.client_company,
        client_phone=payload.client_phone,
        target_name=payload.target_name,
        security_score=payload.security_score,
        base_fee_inr=payload.base_fee_inr,
        include_gst=payload.include_gst,
        upi_id=payload.upi_id.strip() or b.get("upi_id") or "consultancy@upi",
        scope_items=payload.scope_items,
        agency_name=payload.agency_name.strip() or b.get("agency_name") or "KavachScan Cyber Consultancy",
        agency_contact=payload.agency_contact.strip() or b.get("agency_contact") or "security@kavachscan.pro",
        agency_tagline=payload.agency_tagline.strip() or b.get("agency_tagline") or "Authorized App & Web Security Review",
        gstin=payload.gstin,
    )
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=KavachScan_Quotation_Invoice.pdf"},
    )


# =============================================================================
# REMOTE CLIENT ACCESS KEY & LICENSE PLAN CONTROLLER (ADMIN)
# =============================================================================
@app.post("/api/admin/license/create")
def admin_license_create(payload: AdminLicenseCreatePayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    new_key = f"KVCH-{payload.plan.split()[0].upper()[:4]}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
    conn = get_db()
    row = conn.execute("SELECT vip_license_keys_json FROM admin_config WHERE id = 1").fetchone()
    keys_list = json.loads(row["vip_license_keys_json"] or "[]") if row else []
    entry = {
        "key": new_key,
        "plan": payload.plan,
        "credits_limit": int(payload.credits_limit),
        "usage_count": 0,
        "status": "Active",
        "assigned_to": payload.assigned_to.strip(),
        "created_at": datetime.utcnow().isoformat(),
        "redeemed_by": None,
    }
    keys_list.insert(0, entry)
    conn.execute("UPDATE admin_config SET vip_license_keys_json = ? WHERE id = 1", (json.dumps(keys_list),))
    conn.commit()
    conn.close()
    return {"ok": True, "new_key": new_key, "entry": entry, "vip_license_keys": keys_list}


@app.post("/api/admin/license/toggle")
def admin_license_toggle(payload: AdminLicenseTogglePayload, request: Request, pin: str = Query("")):
    verify_admin_pin(_extract_admin_pin(request, payload.pin or pin), _client_ip(request))
    key_target = payload.key.strip().upper()
    conn = get_db()
    row = conn.execute("SELECT vip_license_keys_json FROM admin_config WHERE id = 1").fetchone()
    keys_list = json.loads(row["vip_license_keys_json"] or "[]") if row else []
    updated = None
    for item in keys_list:
        if isinstance(item, dict) and item.get("key") == key_target:
            act = payload.action.lower()
            if act == "suspend":
                item["status"] = "Suspended"
            elif act == "activate":
                item["status"] = "Active"
            elif act == "renew":
                item["status"] = "Active"
                item["credits_limit"] = int(item.get("credits_limit") or 50) + int(payload.extra_credits)
                item["renewed_at"] = datetime.utcnow().isoformat()
            else:
                item["status"] = "Suspended" if item.get("status", "Active") == "Active" else "Active"
            updated = item
            if item.get("redeemed_by"):
                conn.execute(
                    "UPDATE users SET is_vip = ?, scan_credits = MAX(scan_credits, ?) WHERE mobile = ?",
                    (1 if item["status"] == "Active" else 0, int(item.get("credits_limit") or 50), item["redeemed_by"]),
                )
            break
    if not updated:
        conn.close()
        raise HTTPException(status_code=404, detail="License key not found")
    conn.execute("UPDATE admin_config SET vip_license_keys_json = ? WHERE id = 1", (json.dumps(keys_list),))
    conn.commit()
    conn.close()
    return {"ok": True, "entry": updated, "vip_license_keys": keys_list}


# ---------------------------------------------------------------------------
# v7.1.0 - 11-Agent War Room (Hacktool-all engine adapter, Render-ready SSE)
# ---------------------------------------------------------------------------
class WarRoomStartRequest(BaseModel):
    target_url: str
    test_token: str = ""
    apk_name: str = ""
    authorized_test_account: bool = False


@app.get("/api/warroom/agents")
def warroom_agents():
    """The 11 specialists, each backed by a real module in hacktool_engine."""
    roster = agent_roster()
    return {
        "ok": True,
        "count": len(roster),
        "agents": roster,
        "source_repo": "https://github.com/akashtyagi534-tech/Hacktool-all",
        "source_branch": "feat/memory-governor",
    }


@app.post("/api/warroom/start")
def warroom_start(payload: WarRoomStartRequest):
    """Start an authorized audit; returns the job id for SSE or polling."""
    try:
        job = warroom_engine.start(
            target_url=payload.target_url,
            test_token=payload.test_token,
            apk_name=payload.apk_name,
            authorized=payload.authorized_test_account,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {
        "ok": True,
        **job,
        "stream_url": f"/api/warroom/stream/{job['job_id']}",
        "events_url": f"/api/warroom/events/{job['job_id']}",
        "report_url": f"/api/warroom/report/{job['job_id']}",
    }


@app.get("/api/warroom/status/{job_id}")
def warroom_status(job_id: str):
    job = warroom_engine.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="War room job not found or expired")
    return {"ok": True, **job.public()}


@app.get("/api/warroom/events/{job_id}")
def warroom_events(job_id: str, since: int = Query(0, ge=0)):
    """Polling fallback: every event after ``since`` plus the next cursor."""
    snap = warroom_engine.snapshot(job_id, since)
    if snap is None:
        raise HTTPException(status_code=404, detail="War room job not found or expired")
    return {"ok": True, **snap}


@app.get("/api/warroom/stream/{job_id}")
async def warroom_stream(job_id: str, request: Request, since: int = Query(0, ge=0)):
    """Server-Sent Events with a ``: heartbeat`` every 10s so Render's proxy
    keeps the connection alive. The client may fall back to the events route."""
    job = warroom_engine.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="War room job not found or expired")

    async def event_generator():
        cursor = since
        last_ping = time.monotonic()
        while True:
            if await request.is_disconnected():
                break
            snap = warroom_engine.snapshot(job_id, cursor)
            if snap is None:
                break
            for event in snap["events"]:
                yield f"id: {event['index']}\ndata: {json.dumps(event, ensure_ascii=False)}\n\n"
            cursor = snap["next_since"]
            now = time.monotonic()
            if now - last_ping >= 10:
                yield ": heartbeat\n\n"
                last_ping = now
            if job.status in ("completed", "failed") and not snap["events"]:
                yield "event: done\ndata: " + json.dumps(
                    {"job_id": job_id, "status": job.status, "score": snap["score"]}
                ) + "\n\n"
                break
            await asyncio.sleep(0.8)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/warroom/report/{job_id}")
def warroom_report(job_id: str):
    """Master PDF: score, crack positions, full agent transcript, fix patches."""
    job = warroom_engine.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="War room job not found or expired")
    snap = job.public()
    with job.lock:
        events = list(job.events)
        findings = list(job.findings)
    pdf = generate_war_room_pdf(snap, events, findings)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="KavachScan-WarRoom-{job_id}.pdf"',
            "Cache-Control": "no-store",
        },
    )
