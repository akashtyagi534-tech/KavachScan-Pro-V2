"""KavachScan Pro Max — White-Label Executive PDF Report (v4.6.0, additive).

Uses reportlab (already pinned). Generates a boardroom-ready audit report with:
cover scorecard, AI Brain executive summary, masked exposed-secret rotation plan,
and a detailed findings table with evidence and copy-paste fixes.

Secret policy: raw credential material is NEVER rendered — exposed keys use
masked previews only, and the rotation section carries provider revoke steps.
"""

from __future__ import annotations

import io
import json
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen import canvas

EMERALD = colors.HexColor("#00F5A0")
CYAN = colors.HexColor("#00D9F5")
CRIMSON = colors.HexColor("#FF2A5F")
ORANGE = colors.HexColor("#FF8A00")
OBSIDIAN = colors.HexColor("#06090F")
SLATE = colors.HexColor("#475569")

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_COLORS = {
    "CRITICAL": CRIMSON,
    "HIGH": ORANGE,
    "MEDIUM": CYAN,
    "LOW": EMERALD,
    "INFO": SLATE,
}


def _safe(value, limit: int = 400) -> str:
    """ASCII-safe PDF text — avoids Helvetica Devanagari rendering artifacts."""
    text = str(value if value is not None else "")
    replacements = {
        "₹": "Rs. ", "•": "-", "→": "->", "—": "-", "–": "-",
        "“": '"', "”": '"', "‘": "'", "’": "'", "…": "...", "✓": "[OK]",
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    text = "".join(ch if 32 <= ord(ch) < 127 or ch == "\n" else " " for ch in text)
    text = " ".join(line.strip() for line in text.splitlines() if line.strip())
    return text[:limit]


def _wrap(text: str, font: str, size: float, width: float) -> list[str]:
    return simpleSplit(_safe(text), font, size, width) or [""]


def _sev(finding: dict) -> str:
    return str(finding.get("severity", "Medium")).strip().upper()[:8]


def _finding_evidence(finding: dict) -> str:
    """Use masked evidence for secret findings; never emit raw key strings."""
    category = str(finding.get("category", "")).lower()
    title = str(finding.get("title_en", "")).lower()
    if "secret" in category or "exposed" in title or "key" in title:
        return str(finding.get("masked_preview") or "Masked credential evidence")
    return str(finding.get("extracted_evidence") or finding.get("live_proof_preview") or "See exact location")


class _PdfWriter:
    def __init__(self, buffer: io.BytesIO, agency: str):
        self.c = canvas.Canvas(buffer, pagesize=A4)
        self.w, self.h = A4
        self.y = self.h - 44
        self.page = 1
        self.agency = _safe(agency, 60)

    def new_page(self):
        self.footer()
        self.c.showPage()
        self.page += 1
        self.y = self.h - 46

    def ensure(self, needed: float):
        if self.y - needed < 54:
            self.new_page()

    def line(self, text: str, font: str = "Helvetica", size: float = 9.5,
             color=None, indent: float = 44, width: float = None, gap: float = 3):
        width = width or (self.w - 88 - indent)
        for row in _wrap(text, font, size, width):
            self.ensure(size + gap + 2)
            self.c.setFont(font, size)
            self.c.setFillColor(color or colors.HexColor("#1E293B"))
            self.c.drawString(indent, self.y, row)
            self.y -= size + gap

    def heading(self, text: str, color=EMERALD):
        self.ensure(34)
        self.c.setFillColor(colors.HexColor("#F1F5F9"))
        self.c.rect(38, self.y - 5, self.w - 76, 23, fill=1, stroke=0)
        self.c.setFillColor(color)
        self.c.setFont("Helvetica-Bold", 12)
        self.c.drawString(46, self.y + 2, _safe(text, 110))
        self.y -= 32

    def footer(self):
        self.c.setFillColor(OBSIDIAN)
        self.c.rect(0, 0, self.w, 34, fill=1, stroke=0)
        self.c.setFillColor(EMERALD)
        self.c.setFont("Helvetica-Bold", 8.5)
        self.c.drawString(44, 13, f"{self.agency} | CONFIDENTIAL - AUTHORIZED AUDIT ONLY")
        self.c.setFillColor(colors.white)
        self.c.drawRightString(self.w - 44, 13, f"Page {self.page}")


def generate_executive_pdf(
    target_name: str,
    security_score: int,
    summary: dict | None = None,
    findings: list[dict] | None = None,
    ai_summary: dict | None = None,
    exposed_keys: list[dict] | None = None,
    agency_name: str = "KavachScan Cyber Consultancy",
    agency_contact: str = "security@kavachscan.pro",
    agency_tagline: str = "Authorized App & Web Security Review",
    generated_at: str = "",
) -> bytes:
    """Build the white-label executive PDF and return raw bytes."""
    findings = findings or []
    exposed_keys = exposed_keys or []
    summary = summary or {}
    ai = ai_summary or {}
    stamp = generated_at or datetime.utcnow().isoformat()
    buf = io.BytesIO()
    w = _PdfWriter(buf, agency_name)

    # ---- Cover / scorecard --------------------------------------------------
    w.c.setFillColor(OBSIDIAN)
    w.c.rect(0, w.h - 112, w.w, 112, fill=1, stroke=0)
    w.c.setFillColor(EMERALD)
    w.c.setFont("Helvetica-Bold", 9)
    w.c.drawString(44, w.h - 30, "KAVACHSCAN PRO MAX  |  EXECUTIVE SECURITY REPORT")
    w.c.setFillColor(colors.white)
    w.c.setFont("Helvetica-Bold", 20)
    w.c.drawString(44, w.h - 62, _safe(target_name, 70))
    w.c.setFillColor(CYAN)
    w.c.setFont("Helvetica", 9)
    w.c.drawString(44, w.h - 82, f"{agency_tagline}  |  Generated (UTC): {_safe(stamp, 30)}")
    w.c.setFillColor(EMERALD)
    w.c.setFont("Helvetica-Bold", 34)
    w.c.drawRightString(w.w - 44, w.h - 70, f"{int(security_score or 0)}/100")
    w.c.setFillColor(colors.white)
    w.c.setFont("Helvetica", 8)
    w.c.drawRightString(w.w - 44, w.h - 86, "KAVACH SCORE")

    w.y = w.h - 138
    w.heading("Severity Breakdown", CYAN)
    counts = {
        "CRITICAL": int(summary.get("critical", 0) or 0),
        "HIGH": int(summary.get("high", 0) or 0),
        "MEDIUM": int(summary.get("medium", 0) or 0),
        "LOW": int(summary.get("low", 0) or 0),
        "INFO": int(summary.get("info", 0) or 0),
    }
    col_w = (w.w - 88) / len(SEVERITY_ORDER)
    for idx, sev in enumerate(SEVERITY_ORDER):
        x = 44 + idx * col_w
        w.c.setFillColor(SEVERITY_COLORS[sev])
        w.c.roundRect(x, w.y - 34, col_w - 6, 30, 5, fill=1, stroke=0)
        w.c.setFillColor(colors.white)
        w.c.setFont("Helvetica-Bold", 15)
        w.c.drawCentredString(x + (col_w - 6) / 2, w.y - 20, str(counts[sev]))
        w.c.setFont("Helvetica-Bold", 7.5)
        w.c.drawCentredString(x + (col_w - 6) / 2, w.y - 29, sev)
    w.y -= 44

    # ---- v6.3.0 Zero-Payment (Rs.0 -> Rs.500) Tamper Proof (top block) -----
    zp = ai.get("zero_payment_proof") or {}
    if isinstance(zp, dict) and zp:
        zp_verdict = str(zp.get("verdict") or "NOT_RUN")
        zp_color = (
            CRIMSON
            if zp_verdict == "VULNERABLE_ZERO_PAYMENT_CREDIT"
            else (
                ORANGE
                if zp_verdict in ("SERVER_PROTECTED_CLIENT_EXPOSED", "PARTIAL_OR_UNVALIDATED_2XX")
                else EMERALD
            )
        )
        before = zp.get("before_balance")
        after = zp.get("after_balance")
        diff = zp.get("diff_balance")
        tampered = zp.get("tampered_amount")
        w.heading("Zero-Payment Tamper Proof (Rs.0 -> Rs.500) — Authorized Test ID", zp_color)
        w.line(
            "Before Balance: {}  ->  Tampered Request: Rs.{} (Rs.0 Paid)  ->  "
            "After Balance: {}  ->  Exact Diff: {}".format(
                _safe(before if before is not None else "--", 20),
                _safe(tampered if tampered is not None else 500, 20),
                _safe(after if after is not None else "--", 20),
                _safe(diff if diff is not None else "--", 20),
            ),
            "Helvetica-Bold",
            10,
            zp_color,
        )
        w.line(
            "Verdict: " + _safe(zp.get("verdict_label_en") or zp_verdict, 220),
            "Helvetica-Bold",
            8.6,
            zp_color,
        )
        if zp.get("headline_en"):
            w.line(_safe(zp.get("headline_en"), 320), "Helvetica-Bold", 8.6, colors.black)
        if zp.get("proof_summary_en"):
            w.line(_safe(zp.get("proof_summary_en"), 1000), size=8.2)
        if zp.get("headline_hi"):
            w.line("HI: " + _safe(zp.get("headline_hi"), 320), size=8.0, color=SLATE)
        if zp.get("proof_summary_hi"):
            w.line("HI: " + _safe(zp.get("proof_summary_hi"), 1000), size=8.0, color=SLATE)
        for variant in (zp.get("variants") or [])[:3]:
            if not isinstance(variant, dict):
                continue
            v_color = EMERALD if variant.get("accepted") else SLATE
            w.line(
                "  [{}] {} -> HTTP {} | credited={} | balance_after={} | diff={}".format(
                    _safe(variant.get("variant"), 40),
                    _safe(variant.get("label"), 120),
                    _safe(variant.get("status"), 8),
                    bool(variant.get("credited")),
                    _safe(variant.get("balance_after"), 20),
                    _safe(variant.get("balance_diff"), 20),
                ),
                size=7.6,
                color=v_color,
            )
        for action in (zp.get("next_actions") or [])[:5]:
            w.line("Fix: " + _safe(action, 240), size=7.8, color=CYAN)
        w.y -= 4

    # ---- AI executive summary ----------------------------------------------
    w.heading("AI Brain Executive Summary")
    w.line(_safe(ai.get("headline_en") or ai.get("headline_hi") or "Executive audit summary", 260),
           "Helvetica-Bold", 11, EMERALD)
    w.line(_safe(ai.get("summary_en") or ai.get("summary_hi") or "No summary available.", 900), size=9.5)
    w.line(f"AI Engine: {_safe(ai.get('engine') or 'rule-based', 60)}", size=8, color=SLATE)
    for item in (ai.get("priorities") or [])[:5]:
        if isinstance(item, dict):
            w.line(f"Priority: {_safe(item.get('title', ''), 120)}", "Helvetica-Bold", 9, ORANGE)
            w.line(f"Why: {_safe(item.get('why', ''), 220)}", size=8.5)
    for action in (ai.get("next_actions") or [])[:5]:
        w.line(f"- {_safe(action, 180)}", size=8.5, color=CYAN)

    # ---- v4.7.0 Unified App + Server + Wallet verdict ----------------------
    if ai.get("unified"):
        w.heading("Unified App + Server + Wallet Verdict", EMERALD)
        app_st = ai.get("app_status") or {}
        srv_st = ai.get("server_status") or {}
        wal_st = ai.get("wallet_status") or {}
        if app_st.get("applicable"):
            w.line(
                "App Security: {}/100 (Grade {}) - {} finding(s)".format(
                    app_st.get("score", "--"),
                    app_st.get("grade", "-"),
                    app_st.get("finding_count", 0),
                ),
                "Helvetica-Bold",
                9,
                EMERALD,
            )
            w.line(_safe(ai.get("app_risk_en") or app_st.get("app_risk_en") or "", 600), size=8.5)
        if srv_st.get("applicable"):
            origins = ", ".join([_safe(o, 70) for o in (srv_st.get("discovered_origins") or [])[:3]])
            w.line(
                "Live Server: {}/100 (Grade {}) - origin(s): {}".format(
                    srv_st.get("score", "--"),
                    srv_st.get("grade", "-"),
                    origins or "n/a",
                ),
                "Helvetica-Bold",
                9,
                CYAN,
            )
            w.line(_safe(ai.get("server_risk_en") or srv_st.get("server_risk_en") or "", 600), size=8.5)
        w.line(
            "Wallet / Withdrawal / Game Logic: {} risk".format(
                _safe(wal_st.get("risk") or "UNKNOWN", 30)
            ),
            "Helvetica-Bold",
            9,
            CRIMSON if str(wal_st.get("risk", "")).upper() in ("HIGH", "MEDIUM-HIGH") else ORANGE,
        )
        w.line(_safe(ai.get("wallet_risk_en") or wal_st.get("verdict_en") or "", 900), size=8.5)
        if ai.get("overall_verdict_en"):
            w.line(_safe(ai["overall_verdict_en"], 700), size=8.5, color=SLATE)

    # ---- v4.8.0 Authorized Test-ID Amount Tamper PoC (Rs.10 -> Rs.500) -----
    poc = ai.get("tamper_poc") or {}
    if poc:
        ok_credit = poc.get("verdict") == "VULNERABLE_AMOUNT_CREDITED"
        ok_partial = poc.get("verdict") == "PARTIAL_OR_UNVALIDATED_2XX"
        poc_color = CRIMSON if ok_credit else (ORANGE if ok_partial else EMERALD)
        w.heading("Authorized Test-ID Amount Tamper PoC (Rs.10 -> Rs.500)", poc_color)
        w.line(_safe(poc.get("verdict_label_en") or "", 260), "Helvetica-Bold", 10, poc_color)
        w.line(
            "Target: {}  |  Method: {}  |  Token: {}".format(
                _safe(poc.get("target_url") or "-", 140),
                _safe(poc.get("method") or "-", 10),
                _safe(poc.get("token_masked") or "(none)", 24),
            ),
            size=8,
            color=SLATE,
        )
        w.line(
            "Before Balance: {}   |   Sent (Tampered): Rs.{}   |   After Balance: {}".format(
                _safe(poc.get("before_balance"), 24),
                _safe(poc.get("tampered_amount"), 24),
                _safe(poc.get("after_balance"), 24),
            ),
            "Helvetica-Bold",
            9.5,
            poc_color,
        )
        w.line(
            "Exact Balance Diff: {}   |   Original Amount: Rs.{}   |   Main HTTP: {}".format(
                _safe(poc.get("diff_balance"), 24),
                _safe(poc.get("original_amount"), 24),
                _safe(poc.get("main_http_status"), 12),
            ),
            size=8.5,
        )
        w.line(
            "Control checks -> Unauthenticated HTTP: {} | Replay HTTP: {} | Idempotency guard: {} | IDOR probe: {}".format(
                _safe(poc.get("unauth_status"), 12),
                _safe(poc.get("replay_status"), 12),
                "present" if poc.get("replay_guard_present") else "missing",
                "applied" if poc.get("idor_applicable") else "n/a",
            ),
            size=8,
            color=SLATE,
        )
        w.line(
            "Token tamper -> Verdict: {} | alg=none HTTP: {} ({}) | Bad signature HTTP: {} ({}) | Source: {}".format(
                _safe(poc.get("token_verdict") or "n/a", 30),
                _safe(poc.get("alg_none_status"), 12),
                "ACCEPTED" if poc.get("alg_none_accepted") else "rejected",
                _safe(poc.get("bad_signature_status"), 12),
                "ACCEPTED" if poc.get("bad_signature_accepted") else "rejected",
                _safe(poc.get("token_source") or "none", 20),
            ),
            size=8,
            color=CRIMSON if (poc.get("alg_none_accepted") or poc.get("bad_signature_accepted")) else SLATE,
        )
        w.line(_safe(poc.get("proof_summary_en") or "", 1200), size=8.5)
        if poc.get("proof_summary_hi"):
            w.line(_safe(poc.get("proof_summary_hi"), 1200), size=8.5, color=SLATE)
        fix = poc.get("server_fix") or ""
        if fix:
            w.line("Recommended server fix:", "Helvetica-Bold", 8.5, CYAN)
            for line_no, fix_line in enumerate(_safe(fix, 700).splitlines()[:8], start=1):
                w.line(f"  Fix {line_no}: {fix_line}", size=7.6, color=colors.HexColor("#1E293B"))

        practical = poc.get("practical_lab") or {}
        checks = practical.get("checks") or poc.get("practical_checks") or []
        if checks:
            p_summary = practical.get("summary") or {}
            p_vuln = int(p_summary.get("vulnerable_count") or 0)
            p_color = CRIMSON if p_vuln else EMERALD
            w.heading("Interactive Practical PoC Lab (Live Client Checks)", p_color)
            catalog_total = "1,850+"
            catalog_ids = "1850"
            try:
                from scanner.checks_500_registry import get_total_checks

                total_now = int(get_total_checks())
                catalog_total = f"{total_now:,}"
                catalog_ids = f"{total_now:04d}"
            except Exception:
                pass
            w.line(
                "Check catalog: {} integrated checks (CHK-0001..CHK-{})  |  Lab checks: {}".format(
                    catalog_total,
                    catalog_ids,
                    _safe(len(checks), 8),
                ),
                "Helvetica-Bold",
                8.4,
                CYAN,
            )
            w.line(
                "Checks: {}  |  VULNERABLE: {}  |  PROTECTED: {}  |  Not tested: {}".format(
                    _safe(p_summary.get("total_checks", len(checks)), 8),
                    _safe(p_vuln, 8),
                    _safe(p_summary.get("protected_count"), 8),
                    _safe(p_summary.get("not_tested_count"), 8),
                ),
                "Helvetica-Bold",
                9,
                p_color,
            )
            for item in checks[:16]:
                w.ensure(48)
                verdict = str(item.get("verdict") or ("VULNERABLE" if item.get("vulnerable") else "PROTECTED"))
                row_color = CRIMSON if verdict == "VULNERABLE" else EMERALD
                w.line(
                    "{}  |  {}  -> HTTP {}".format(
                        _safe(item.get("check_type"), 40),
                        verdict,
                        _safe(item.get("http_status"), 8),
                    ),
                    "Helvetica-Bold",
                    8.6,
                    row_color,
                )
                w.line(
                    "Endpoint: {} {}".format(
                        _safe(item.get("method") or "POST", 8),
                        _safe(item.get("endpoint") or "-", 150),
                    ),
                    size=7.6,
                    color=SLATE,
                )
                if item.get("before_balance") is not None or item.get("after_balance") is not None:
                    w.line(
                        "Balance: {} -> {}  (diff {})".format(
                            _safe(item.get("before_balance"), 20),
                            _safe(item.get("after_balance"), 20),
                            _safe(item.get("balance_diff"), 20),
                        ),
                        size=7.6,
                    )
                if item.get("explanation_en"):
                    w.line("Result (EN): " + _safe(item.get("explanation_en"), 300), size=7.4, color=SLATE)
                if item.get("attack_chain_en"):
                    w.line("Attack chain: " + _safe(item.get("attack_chain_en"), 320), size=7.4, color=CRIMSON)
                if item.get("raw_request_curl"):
                    w.line("Reproduce (curl):", "Helvetica-Bold", 7.2, CYAN)
                    for curl_line in _safe(item.get("raw_request_curl"), 700).splitlines()[:6]:
                        w.line("  " + curl_line, size=6.8, color=colors.HexColor("#1E293B"))
            owasp = practical.get("owasp_api_top10") or poc.get("owasp_api_top10") or {}
            items = owasp.get("items") or []
            if items:
                w.heading("OWASP API Security Top 10 (2023) Matrix", EMERALD)
                for entry in items:
                    status = str(entry.get("status") or "NOT_TESTED")
                    entry_color = (
                        CRIMSON if status == "VULNERABLE"
                        else EMERALD if status == "PROTECTED"
                        else SLATE
                    )
                    w.line(
                        "{} {}  ->  {}".format(
                            _safe(entry.get("id"), 12),
                            _safe(entry.get("name"), 70),
                            status,
                        ),
                        "Helvetica-Bold",
                        8,
                        entry_color,
                    )

        panel = poc.get("admin_panel") or {}
        if panel:
            w.heading("Target Admin & Exposure Panel (Authorized Test ID)", EMERALD)
            w.line(
                "Target: {}  |  Panel ready: {}  |  Active actions: {}  |  Blocked probes: {}".format(
                    _safe(panel.get("target_origin") or "-", 120),
                    "YES" if panel.get("panel_ready") else "NO",
                    len(panel.get("active_panel_actions") or []),
                    _safe(panel.get("skipped_blocked_count"), 12),
                ),
                size=8,
                color=SLATE,
            )
            w.line(
                "Balance: {} -> {}  (diff {})   |   Token: {}".format(
                    _safe(panel.get("balance_before"), 24),
                    _safe(panel.get("balance_after"), 24),
                    _safe(panel.get("balance_diff"), 24),
                    _safe(panel.get("token_masked") or "(none)", 24),
                ),
                "Helvetica-Bold",
                9,
            )
            for action in (panel.get("active_panel_actions") or [])[:8]:
                w.line(
                    "GREEN [OK] {} -> HTTP {} | before {} -> after {} | {}".format(
                        _safe(action.get("label"), 80),
                        _safe(action.get("http_status"), 8),
                        _safe(action.get("before_balance"), 16),
                        _safe(action.get("after_balance"), 16),
                        _safe(action.get("endpoint"), 140),
                    ),
                    size=7.8,
                    color=EMERALD,
                )
            exposed = panel.get("exposed_user_records") or {}
            if exposed.get("masked_preview_rows"):
                w.line(
                    "EXPOSED USER API: {} | total exposed: {}".format(
                        _safe(exposed.get("endpoint"), 150),
                        _safe(exposed.get("total_exposed_count"), 12),
                    ),
                    "Helvetica-Bold",
                    8,
                    CRIMSON,
                )
                for user_row in (exposed.get("masked_preview_rows") or [])[:10]:
                    w.line(
                        "  User: {} | {} | {} | balance {}".format(
                            _safe(user_row.get("user_id"), 24),
                            _safe(user_row.get("name"), 24),
                            _safe(user_row.get("masked_phone"), 20),
                            _safe(user_row.get("balance"), 20),
                        ),
                        size=7.4,
                        color=colors.HexColor("#1E293B"),
                    )
            matrix = panel.get("capability_matrix") or {}
            for blocked in (matrix.get("blocked_protected") or [])[:8]:
                w.line(
                    "RED [BLOCKED] {} -> HTTP {} | {}".format(
                        _safe(blocked.get("capability"), 80),
                        _safe(blocked.get("http_status"), 8),
                        _safe(blocked.get("reason"), 90),
                    ),
                    size=7.6,
                    color=CRIMSON,
                )
            w.line(_safe(panel.get("summary_en") or "", 600), size=8.2)
            w.line(_safe(panel.get("summary_hi") or "", 600), size=8.2, color=SLATE)
            if panel.get("server_fix_en"):
                w.line("Panel fix (EN): " + _safe(panel.get("server_fix_en"), 400), size=7.6, color=CYAN)
            if panel.get("server_fix_hi"):
                w.line("Panel fix (HI): " + _safe(panel.get("server_fix_hi"), 400), size=7.6, color=SLATE)

    # ---- v4.9.6 Deep Website Recon (JS / source maps / paths / GraphQL) ------
    deep = ai.get("deep_web_recon") or (poc.get("deep_web_recon") if poc else {}) or {}
    if deep:
        engines = deep.get("engines") or {}
        js = engines.get("js_bundles") or {}
        paths = engines.get("path_prober") or {}
        gql = engines.get("graphql") or {}
        idor = engines.get("idor") or {}
        w.heading("Deep Website Recon (JS / Source Maps / Paths / GraphQL)", CYAN)
        w.line(
            "Target: {}  |  Bundles: {}  |  Source maps: {}  |  Hidden routes: {}  |  WebSockets: {}".format(
                _safe(deep.get("target_url") or "-", 120),
                _safe(js.get("bundles_fetched"), 8),
                len(js.get("sourcemaps_found") or []),
                len(js.get("hidden_api_routes") or []),
                len(js.get("websocket_endpoints") or []),
            ),
            size=8,
            color=SLATE,
        )
        for route in (js.get("hidden_api_routes") or [])[:8]:
            w.line("  API: " + _safe(route, 150), size=7.5)
        for ws in (js.get("websocket_endpoints") or [])[:4]:
            w.line("  WS: " + _safe(ws, 150), size=7.5, color=CYAN)
        for key in (js.get("client_keys_masked") or [])[:4]:
            w.line("  CLIENT KEY: " + _safe(key, 40), size=7.5, color=CRIMSON)
        for entry in (paths.get("exposed") or [])[:6]:
            w.line(
                "  EXPOSED: {} -> HTTP {} ({})".format(
                    _safe(entry.get("path"), 60),
                    _safe(entry.get("status"), 8),
                    _safe(entry.get("content_type") or "-", 30),
                ),
                size=7.5,
                color=CRIMSON,
            )
        w.line(
            "GraphQL introspection: {} ({} types)  |  IDOR check: {} ({})".format(
                "ENABLED" if gql.get("introspection") else "disabled/not found",
                _safe(gql.get("types"), 8),
                "VULNERABLE" if idor.get("vulnerable") else ("tested" if idor.get("tested") else "not tested"),
                _safe(idor.get("detail"), 100),
            ),
            size=8,
            color=EMERALD if not idor.get("vulnerable") else CRIMSON,
        )
        if deep.get("server_fix_en"):
            w.line("Recon fix (EN): " + _safe(deep.get("server_fix_en"), 400), size=7.6, color=CYAN)
        if deep.get("server_fix_hi"):
            w.line("Recon fix (HI): " + _safe(deep.get("server_fix_hi"), 400), size=7.6, color=SLATE)

    # ---- v6.2.0 Client Audit & Threat-Model Matrix (unified master PDF) -----
    client_audit = ai.get("client_audit") or {}
    ca_matrix = client_audit.get("client_audit_console_matrix") or {}
    ca_items = ca_matrix.get("items") or []
    if ca_items:
        ca_summary = client_audit.get("summary") or ca_matrix.get("summary") or {}
        ca_scorecard = client_audit.get("executive_scorecard") or {}
        posture = str(ca_scorecard.get("posture") or "NOT RUN")
        posture_color = EMERALD if posture == "STRONG" else (ORANGE if posture == "MODERATE" else CRIMSON)
        w.heading("Client Audit & Threat-Model Matrix (Unified Master PDF)", posture_color)
        w.line(
            "Endpoints: {}  |  Needs remediation: {}  |  Protected: {}  |  Posture: {}  |  Risk score: {}".format(
                _safe(ca_summary.get("total_endpoints", len(ca_items)), 8),
                _safe(ca_summary.get("needs_remediation"), 8),
                _safe(ca_summary.get("protected"), 8),
                posture,
                _safe(ca_scorecard.get("risk_score"), 8),
            ),
            "Helvetica-Bold",
            9,
            posture_color,
        )
        for item in ca_items[:18]:
            status = str(item.get("status") or "PROTECTED")
            row_color = CRIMSON if status == "NEEDS_REMEDIATION" else EMERALD
            w.ensure(42)
            w.line(
                "{} {}  ->  {} (HTTP {})".format(
                    _safe(item.get("method") or "GET", 8),
                    _safe(item.get("path") or item.get("endpoint") or "-", 120),
                    status,
                    _safe(item.get("http_status"), 8),
                ),
                "Helvetica-Bold",
                8.2,
                row_color,
            )
            flagged = [
                str(c.get("title_en") or "")
                for c in (item.get("checks") or [])
                if isinstance(c, dict) and c.get("status") == "NEEDS_REMEDIATION"
            ]
            if flagged:
                w.line("Flagged: " + _safe(", ".join(flagged[:4]), 260), size=7.6, color=row_color)
            rem = item.get("remediation") if isinstance(item.get("remediation"), dict) else {}
            if rem.get("explain_en"):
                w.line("Fix (EN): " + _safe(rem.get("explain_en"), 300), size=7.5, color=SLATE)
            code = rem.get("python") or rem.get("node") or rem.get("java") or ""
            if code:
                w.line("Remediation snippet:", "Helvetica-Bold", 7.4, CYAN)
                for code_line in _safe(code, 500).splitlines()[:5]:
                    w.line("  " + code_line, size=6.8, color=colors.HexColor("#1E293B"))
        priority = client_audit.get("priority_actions") or ca_matrix.get("priority_actions") or []
        for action in priority[:6]:
            if isinstance(action, dict):
                label = "{} {} - {}".format(
                    _safe(action.get("method") or "", 8),
                    _safe(action.get("endpoint") or "", 110),
                    _safe(action.get("fix_title_en") or action.get("risk_category") or "", 120),
                )
            else:
                label = _safe(action, 240)
            w.line("Priority: " + label, size=7.6, color=ORANGE)

    # ---- Exposed secrets ----------------------------------------------------
    w.heading("Exposed Secrets & Key Rotation Action Plan", CRIMSON)
    if not exposed_keys:
        w.line("No exposed credentials were detected in this audit.", size=9.5, color=EMERALD)
    for idx, rec in enumerate(exposed_keys[:20], start=1):
        w.ensure(60)
        w.line(f"{idx}. {_safe(rec.get('secret_type', 'Secret'), 90)}", "Helvetica-Bold", 9.5, CRIMSON)
        w.line(f"Masked preview: {_safe(rec.get('masked_preview', '-'), 40)}", size=8.5)
        w.line(f"Location: {_safe(rec.get('exact_location', '-'), 160)}", size=8)
        for guide in (rec.get("rotation") or [])[:2]:
            w.line(f"Provider: {_safe(guide.get('provider', ''), 90)}", size=8.5, color=CYAN)
            if guide.get("revoke_url"):
                w.line(f"Revoke: {_safe(guide['revoke_url'], 140)}", size=8)
            for step in (guide.get("steps_en") or guide.get("steps_hi") or [])[:3]:
                w.line(f"  - {_safe(step, 180)}", size=8)

    # ---- Detailed findings --------------------------------------------------
    w.heading("Detailed Findings, Evidence & Remediation", CYAN)
    if not findings:
        w.line("No findings were produced for this target.", size=9.5, color=EMERALD)
    for idx, f in enumerate(findings[:60], start=1):
        sev = _sev(f)
        w.ensure(70)
        w.line(f"{idx}. [{sev}] {_safe(f.get('title_en', ''), 150)}",
               "Helvetica-Bold", 9.5, SEVERITY_COLORS.get(sev, SLATE))
        w.line(f"Category: {_safe(f.get('category', ''), 110)}", size=8, color=SLATE)
        w.line(f"Exact location: {_safe(f.get('exact_location', ''), 180)}", size=8)
        w.line(f"PoC evidence: {_safe(_finding_evidence(f), 220)}", size=8)
        fix = f.get("remediation_code") or f.get("fix_code") or ""
        if fix:
            for line_no, fix_line in enumerate(_safe(fix, 500).splitlines()[:6], start=1):
                w.line(f"  Fix {line_no}: {fix_line}", size=7.8, color=colors.HexColor("#1E293B"))

    # ---- Final page footer --------------------------------------------------
    w.footer()
    w.c.save()
    return buf.getvalue()


def generate_war_room_pdf(
    job: dict,
    events: list[dict] | None = None,
    findings: list[dict] | None = None,
    agency_name: str = "KavachScan Cyber Consultancy",
    agency_tagline: str = "Authorized App & Web Security Review",
) -> bytes:
    """v7.1.0 - War Room master report: score, crack positions, agent log, fixes."""
    events = events or []
    findings = findings or []
    job = job or {}
    target = str(job.get("target_url") or "authorized-target")
    apk_name = str(job.get("apk_name") or "")
    score = int(job.get("score") or 0)
    created = str(job.get("created_at") or "")
    finished = str(job.get("finished_at") or datetime.utcnow().isoformat())
    by_sev = job.get("findings_by_severity") or {}
    by_sev = {
        sev: int(by_sev.get(sev) or by_sev.get(sev.lower()) or 0)
        for sev in SEVERITY_ORDER
    }

    buf = io.BytesIO()
    w = _PdfWriter(buf, agency_name)

    # ---- 1. Cover / executive summary -----------------------------------
    w.c.setFillColor(OBSIDIAN)
    w.c.rect(0, w.h - 118, w.w, 118, fill=1, stroke=0)
    w.c.setFillColor(EMERALD)
    w.c.setFont("Helvetica-Bold", 9)
    w.c.drawString(44, w.h - 30, "KAVACHSCAN PRO V2  |  11-AGENT WAR ROOM REPORT")
    w.c.setFillColor(colors.white)
    w.c.setFont("Helvetica-Bold", 18)
    w.c.drawString(44, w.h - 60, _safe(target, 62))
    w.c.setFillColor(CYAN)
    w.c.setFont("Helvetica", 8.5)
    badge = f"Target: {_safe(target, 70)}"
    if apk_name:
        badge += f"   |   APK: {_safe(apk_name, 40)}"
    w.c.drawString(44, w.h - 78, badge)
    w.c.drawString(44, w.h - 94, f"{agency_tagline}  |  Started (UTC): {_safe(created, 26)}  |  Finished: {_safe(finished, 26)}")
    w.c.setFillColor(EMERALD if score >= 80 else (ORANGE if score >= 50 else CRIMSON))
    w.c.setFont("Helvetica-Bold", 32)
    w.c.drawRightString(w.w - 44, w.h - 66, f"{score}/100")
    w.c.setFillColor(colors.white)
    w.c.setFont("Helvetica", 8)
    w.c.drawRightString(w.w - 44, w.h - 82, "SECURITY SCORE")

    w.y = w.h - 146
    w.heading("1. Executive Summary & Security Score", CYAN)
    total = sum(int(by_sev.get(s, 0) or 0) for s in SEVERITY_ORDER)
    top_sev = next((s for s in SEVERITY_ORDER if int(by_sev.get(s, 0) or 0) > 0), "INFO")
    w.line(f"The 11-agent war room finished with {total} finding(s). Highest severity: {top_sev}. "
           f"Security score {score}/100 (100 = no issues observed, lower = more risk).", size=9.5)
    w.line(f"Target domain/URL: {_safe(target, 140)}", size=8.5, color=SLATE)
    if apk_name:
        w.line(f"APK badge: {_safe(apk_name, 90)}", size=8.5, color=SLATE)

    # Summary table
    w.ensure(46)
    table_x, table_y = 44, w.y - 4
    col_w = (w.w - 88) / 6
    headers = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "TOTAL"]
    w.c.setFont("Helvetica-Bold", 7.5)
    for idx, label in enumerate(headers):
        w.c.setFillColor(SEVERITY_COLORS.get(label, SLATE) if label != "TOTAL" else EMERALD)
        w.c.drawCentredString(table_x + idx * col_w + col_w / 2, table_y - 2, label)
    w.c.setFont("Helvetica-Bold", 15)
    for idx, label in enumerate(headers):
        value = total if label == "TOTAL" else int(by_sev.get(label, 0) or 0)
        w.c.setFillColor(SEVERITY_COLORS.get(label, SLATE) if label != "TOTAL" else EMERALD)
        w.c.drawCentredString(table_x + idx * col_w + col_w / 2, table_y - 20, str(value))
    w.y = table_y - 34

    # ---- 2. Exact crack positions --------------------------------------
    w.heading("2. Exact Crack Positions (URL, endpoint, parameter, severity, proof)", ORANGE)
    if not findings:
        w.line("No crack positions were confirmed for this target.", size=9, color=EMERALD)
    for idx, f in enumerate(findings[:40], start=1):
        sev = str(f.get("severity", "info")).upper()
        w.ensure(58)
        w.line(f"{idx}. [{sev}] {_safe(f.get('title', ''), 130)}", "Helvetica-Bold", 9, SEVERITY_COLORS.get(sev, SLATE))
        w.line(f"Agent: {_safe(f.get('agent_name', '-'), 60)}   Verified: {f.get('verified', False)}", size=7.8, color=SLATE)
        w.line(f"Endpoint: {_safe(f.get('endpoint', '-'), 170)}", size=7.8)
        w.line(f"URL: {_safe(f.get('url', '-'), 170)}", size=7.8)
        if f.get("parameter"):
            w.line(f"Parameter: {_safe(f.get('parameter'), 80)}", size=7.8)
        w.line(f"Proof: {_safe(f.get('proof', '-'), 220)}", size=7.8, color=SLATE)

    # ---- 3. 11-agent investigation log & chat transcript ----------------
    w.heading("3. 11-Agent Investigation Log & Chat Transcript", CYAN)
    if not events:
        w.line("No agent events were recorded.", size=9, color=SLATE)
    for ev in events[:400]:
        status = str(ev.get("status", "")).lower()
        color = {"found": CRIMSON, "done": EMERALD, "talking": CYAN,
                 "scanning": ORANGE, "thinking": SLATE}.get(status, SLATE)
        w.ensure(30)
        stamp = _safe(str(ev.get("timestamp", ""))[11:19], 12)
        to_agent = str(ev.get("to_agent") or "")
        arrow = f" -> {_safe(to_agent, 30)}" if to_agent else ""
        w.line(f"[{stamp}] {_safe(ev.get('agent_name', 'Agent'), 34)} ({status}){arrow}",
               "Helvetica-Bold", 8, color)
        w.line(_safe(ev.get("message", ""), 260), size=7.8, indent=54)
        thought = str(ev.get("thought") or "").strip()
        if thought:
            w.line("Thinking/tracking: " + _safe(thought, 260), size=7.2, indent=54, color=SLATE)
        position = str(ev.get("target_position") or "").strip()
        if position:
            w.line("Position: " + _safe(position, 200), size=7.2, indent=54, color=SLATE)

    # ---- 4. Ready-to-apply fix code patches -----------------------------
    w.heading("4. Ready-to-Apply Fix Code Patches", EMERALD)
    fixes = [f for f in findings if f.get("fix_code")]
    if not fixes:
        w.line("No remediation patches were generated (no issues with a code fix).", size=9, color=EMERALD)
    for idx, f in enumerate(fixes[:30], start=1):
        sev = str(f.get("severity", "info")).upper()
        w.ensure(60)
        w.line(f"Patch {idx} - [{sev}] {_safe(f.get('title', ''), 120)}",
               "Helvetica-Bold", 9, SEVERITY_COLORS.get(sev, SLATE))
        w.line(f"Applies to: {_safe(f.get('endpoint', '-'), 160)}", size=7.6, color=SLATE)
        for line_no, code_line in enumerate(_safe(f.get("fix_code"), 1200).splitlines()[:14], start=1):
            w.line(f"  {line_no:>2}: {code_line}", size=7.4, indent=54)
        w.y -= 4

    w.footer()
    w.c.save()
    return buf.getvalue()
