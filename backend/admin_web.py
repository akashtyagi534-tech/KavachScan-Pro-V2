"""KavachScan Pro Max v4.4.0 — PIN-Authenticated Dark-Cyber Web Admin Dashboard (/control-panel)."""

import html


def render_control_panel_html(csp_nonce: str, app_version: str = "7.0.0") -> str:
    safe_nonce = html.escape(csp_nonce, quote=True)
    safe_ver = html.escape(app_version, quote=True)
    template = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>KavachScan Pro Max — Master Admin Control Panel</title>
  <style>
    :root {
      --bg: #05080f;
      --card: rgba(13, 23, 38, 0.88);
      --border: rgba(0, 217, 245, 0.25);
      --cyan: #00d9f5;
      --emerald: #00f5a0;
      --orange: #ff8a00;
      --crimson: #ff3366;
      --text: #e2e8f0;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
      background: radial-gradient(circle at top center, #0d2236 0%, #05080f 60%);
      color: var(--text);
      min-height: 100vh;
    }
    .wrap { max-width: 1180px; margin: 0 auto; padding: 16px; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 16px;
      backdrop-filter: blur(12px);
      margin-bottom: 14px;
    }
    .header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      border-bottom: 1px solid rgba(255,255,255,0.08);
      padding-bottom: 14px;
      margin-bottom: 16px;
    }
    .brand { display: flex; align-items: center; gap: 10px; }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 800;
      border: 1px solid var(--cyan);
      color: var(--cyan);
      background: rgba(0, 217, 245, 0.1);
    }
    .badge.ok { border-color: var(--emerald); color: var(--emerald); background: rgba(0, 245, 160, 0.12); }
    .badge.warn { border-color: var(--orange); color: var(--orange); background: rgba(255, 138, 0, 0.12); }
    .badge.crit { border-color: var(--crimson); color: var(--crimson); background: rgba(255, 51, 102, 0.14); }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
    .tab-btn {
      background: #0a1424;
      color: var(--muted);
      border: 1px solid rgba(255,255,255,0.12);
      border-radius: 10px;
      padding: 9px 14px;
      font-weight: 700;
      font-size: 12.5px;
      cursor: pointer;
    }
    .tab-btn.active {
      color: #041019;
      background: linear-gradient(90deg, var(--emerald), var(--cyan));
      border-color: transparent;
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 14px; }
    .kpi-val { font-size: 26px; font-weight: 900; color: var(--emerald); margin-top: 4px; }
    .kpi-lbl { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.7px; }
    input, select, textarea {
      width: 100%;
      background: #04070d;
      color: #fff;
      border: 1px solid rgba(255,255,255,0.15);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 13px;
      margin-top: 5px;
      margin-bottom: 10px;
    }
    label { font-size: 11.5px; color: var(--cyan); font-weight: 700; }
    .btn {
      background: var(--emerald);
      color: #041019;
      border: 0;
      border-radius: 10px;
      padding: 10px 15px;
      font-weight: 900;
      font-size: 12.5px;
      cursor: pointer;
    }
    .btn.cyan { background: var(--cyan); }
    .btn.orange { background: var(--orange); }
    .btn.crimson { background: var(--crimson); color: #fff; }
    .btn.ghost { background: transparent; color: var(--cyan); border: 1px solid var(--cyan); }
    .btn.sm { padding: 5px 10px; font-size: 11px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid rgba(255,255,255,0.07); vertical-align: top; }
    th { color: var(--cyan); font-size: 11px; text-transform: uppercase; }
    .scroll-x { overflow-x: auto; }
    .hidden { display: none !important; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    .toast {
      position: fixed; bottom: 18px; right: 18px; background: #0a1829;
      border: 1px solid var(--emerald); color: #fff; padding: 10px 16px;
      border-radius: 12px; font-size: 12.5px; z-index: 999; display: none;
    }
    .lock-box { max-width: 420px; margin: 72px auto; text-align: center; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  </style>
</head>
<body>
  <div id="toast" class="toast"></div>

  <div id="loginView" class="wrap">
    <div class="card lock-box">
      <div class="badge">KAVACHSCAN PRO MAX v__APP_VER__</div>
      <h2 style="margin:12px 0 6px;color:#00f5a0;">Master Admin Control Panel</h2>
      <p style="font-size:12px;color:#94a3b8;margin-bottom:16px;">
        Constant-time X-Admin-Pin authentication with 5-attempt IP lockout.
      </p>
      <form id="loginForm">
        <label for="pinInput">MASTER ADMIN PIN</label>
        <input id="pinInput" type="password" autocomplete="current-password" placeholder="Enter Master Admin PIN" required />
        <div id="loginErr" style="color:#ff3366;font-size:12px;margin-bottom:10px;"></div>
        <button type="submit" class="btn" style="width:100%;">Unlock Control Panel</button>
      </form>
    </div>
  </div>

  <div id="dashView" class="wrap hidden">
    <div class="header">
      <div class="brand">
        <div>
          <div style="font-size:18px;font-weight:900;color:#00f5a0;">KAVACHSCAN CONTROL PANEL</div>
          <div style="font-size:11px;color:#94a3b8;">Synced with Railway Live Backend &amp; Admin APK • <span id="lockStateBadge" class="badge ok">NORMAL</span></div>
        </div>
        <span class="badge">v__APP_VER__</span>
      </div>
      <div class="row">
        <button id="refreshBtn" class="btn cyan sm">Refresh</button>
        <button id="lockBtn" class="btn ghost sm">Lock Session</button>
      </div>
    </div>

    <div class="tabs">
      <button class="tab-btn active" data-tab="tab1">1. Overview &amp; Live Radar</button>
      <button class="tab-btn" data-tab="tab2">2. License Generator &amp; Manager</button>
      <button class="tab-btn" data-tab="tab3">3. Red Alerts &amp; Security Events</button>
      <button class="tab-btn" data-tab="tab4">4. System Config &amp; Encrypted Keys</button>
      <button class="tab-btn" data-tab="tab5">5. Exposed Keys &amp; Rotation</button>
    </div>

    <!-- TAB 1 -->
    <section id="tab1" class="tab-pane">
      <div class="grid" id="kpiGrid"></div>
      <div class="card">
        <h3 style="margin-top:0;color:#00d9f5;font-size:14px;">Recent Client Scan History</h3>
        <div class="scroll-x">
          <table>
            <thead><tr><th>Target</th><th>Type</th><th>Score</th><th>Timestamp UTC</th></tr></thead>
            <tbody id="scanHistoryBody"></tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h3 style="margin-top:0;color:#00f5a0;font-size:14px;">Live PoC / Repeater / MITM &amp; Telemetry Radar</h3>
        <div class="scroll-x">
          <table>
            <thead><tr><th>Event</th><th>Client</th><th>Target</th><th>Score / Summary</th><th>Time</th></tr></thead>
            <tbody id="telemetryBody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 2 -->
    <section id="tab2" class="tab-pane hidden">
      <div class="card">
        <h3 style="margin-top:0;color:#00f5a0;font-size:14px;">1-Click License Key Generator</h3>
        <div class="grid">
          <div>
            <label for="licPlan">PLAN TIER</label>
            <select id="licPlan">
              <option value="STANDARD">STANDARD (50 Credits)</option>
              <option value="PRO" selected>PRO (250 Credits)</option>
              <option value="VIP_UNLIMITED">VIP_UNLIMITED (9999 Credits)</option>
            </select>
          </div>
          <div>
            <label for="licCredits">CREDITS LIMIT</label>
            <input id="licCredits" type="number" value="250" min="1" />
          </div>
          <div>
            <label for="licClient">CLIENT / AGENCY NAME</label>
            <input id="licClient" type="text" placeholder="e.g. Acme FinTech" />
          </div>
        </div>
        <button id="createLicBtn" class="btn">Generate License Key</button>
      </div>
      <div class="card">
        <h3 style="margin-top:0;color:#00d9f5;font-size:14px;">Issued Client License Keys</h3>
        <div class="scroll-x">
          <table>
            <thead><tr><th>License Key</th><th>Plan</th><th>Assigned To</th><th>Credits</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody id="licensesBody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 3 -->
    <section id="tab3" class="tab-pane hidden">
      <div class="card">
        <h3 style="margin-top:0;color:#ff3366;font-size:14px;">Blocked SSRF, Rate-Limit &amp; Failed Admin PIN Events</h3>
        <div class="scroll-x">
          <table>
            <thead><tr><th>Event Type</th><th>Source IP</th><th>Target / Endpoint</th><th>Detail</th><th>Time</th></tr></thead>
            <tbody id="secEventsBody"></tbody>
          </table>
        </div>
      </div>
      <div class="card">
        <h3 style="margin-top:0;color:#ff8a00;font-size:14px;">Red-Alert Vulnerable Scans</h3>
        <div class="scroll-x">
          <table>
            <thead><tr><th>Target</th><th>Client / Mobile</th><th>Score</th><th>Crit / High</th><th>Time</th></tr></thead>
            <tbody id="redAlertsBody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 4 -->
    <section id="tab4" class="tab-pane hidden">
      <div class="card">
        <h3 style="margin-top:0;color:#00d9f5;font-size:14px;">GitHub Release &amp; OTA Sync Status</h3>
        <div id="releaseSyncBox" style="font-size:12.5px;line-height:1.6;"></div>
      </div>
      <div class="card">
        <h3 style="margin-top:0;color:#00f5a0;font-size:14px;">System Config, Maintenance Banner &amp; Encrypted AI Key Slots</h3>
        <div id="keySlotsSummary" class="row" style="margin-bottom:12px;"></div>
        <div class="grid">
          <div>
            <label for="cfgModel">ACTIVE AI MODEL</label>
            <select id="cfgModel">
              <option value="gemini-3.5-flash-lite">gemini-3.5-flash-lite (recommended)</option>
              <option value="gemini-2.5-flash">gemini-2.5-flash (retired)</option>
              <option value="gemini-2.5-pro">gemini-2.5-pro</option>
              <option value="gemini-3.1-flash-lite">gemini-3.1-flash-lite</option>
            </select>
          </div>
          <div>
            <label for="cfgFreeScans">DAILY FREE SCANS</label>
            <input id="cfgFreeScans" type="number" value="5" min="1" />
          </div>
          <div>
            <label for="cfgLockdown">EMERGENCY LOCKDOWN</label>
            <select id="cfgLockdown">
              <option value="false">Disabled (Operational)</option>
              <option value="true">ENABLED (Block All Public Scans)</option>
            </select>
          </div>
        </div>
        <label for="cfgBanner">MAINTENANCE / ANNOUNCEMENT BANNER (SHOWN IN CLIENT APP)</label>
        <input id="cfgBanner" type="text" placeholder="Leave blank for no banner, or e.g. Scheduled maintenance at 11 PM IST" />
        <div class="grid">
          <div>
            <label for="cfgKey1">ROTATE PRIMARY AI KEY (ENCRYPTED AT REST)</label>
            <input id="cfgKey1" type="password" placeholder="Leave blank to keep existing slot 1" />
          </div>
          <div>
            <label for="cfgKey2">ROTATE BACKUP KEY 2 (ENCRYPTED AT REST)</label>
            <input id="cfgKey2" type="password" placeholder="Leave blank to keep existing slot 2" />
          </div>
          <div>
            <label for="cfgKey3">ROTATE BACKUP KEY 3 (ENCRYPTED AT REST)</label>
            <input id="cfgKey3" type="password" placeholder="Leave blank to keep existing slot 3" />
          </div>
        </div>
        <button id="saveCfgBtn" class="btn">Save Config &amp; Encrypt Keys</button>
      </div>
    </section>

    <!-- TAB 5 — v4.5.0 Exposed Keys (masked only) -->
    <section id="tab5" class="tab-pane hidden">
      <div class="card">
        <h3 style="margin-top:0;color:#ff3366;font-size:14px;">Exposed Keys Found in Client Scans (masked — values never shown)</h3>
        <div class="scroll-x">
          <table>
            <thead><tr><th>Key Type</th><th>Severity</th><th>Masked Preview</th><th>Location</th><th>Target</th><th>Status</th><th>Time</th><th>Rotation Guide</th></tr></thead>
            <tbody id="exposedKeysBody"></tbody>
          </table>
        </div>
      </div>
    </section>
  </div>

  <script nonce="__CSP_NONCE__">
    (function () {
      let adminPin = "";
      let lastConfig = {};

      const esc = (v) => String(v ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");

      const toast = (msg) => {
        const el = document.getElementById("toast");
        el.textContent = msg;
        el.style.display = "block";
        setTimeout(() => { el.style.display = "none"; }, 2600);
      };

      const apiFetch = async (url, opts = {}) => {
        const headers = Object.assign({}, opts.headers || {}, { "X-Admin-Pin": adminPin });
        if (opts.body && !headers["Content-Type"]) {
          headers["Content-Type"] = "application/json";
        }
        const res = await fetch(url, Object.assign({}, opts, { headers }));
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.detail || ("HTTP " + res.status));
        }
        return data;
      };

      const renderDashboard = (d) => {
        const c = d.counts || {};
        document.getElementById("kpiGrid").innerHTML = [
          ["Total Scans", c.total_scans || 0, "#00f5a0"],
          ["Active Licenses", c.active_licenses || 0, "#00d9f5"],
          ["Red Alerts", c.red_alerts || 0, "#ff8a00"],
          ["Blocked / PIN Events", c.security_events || 0, "#ff3366"],
          ["Exposed Keys", c.exposed_keys || 0, "#ff3366"],
        ].map(([lbl, val, clr]) =>
          `<div class="card"><div class="kpi-lbl">${esc(lbl)}</div><div class="kpi-val" style="color:${clr};">${esc(val)}</div></div>`
        ).join("");

        document.getElementById("scanHistoryBody").innerHTML = (d.scan_history || []).map((s) =>
          `<tr>
            <td class="mono">${esc(s.target_name)}</td>
            <td>${esc(s.target_type)}</td>
            <td><span class="badge ${s.security_score >= 85 ? 'ok' : (s.security_score >= 60 ? 'warn' : 'crit')}">${esc(s.security_score)}/100</span></td>
            <td class="mono">${esc((s.created_at || "").slice(0, 19))}</td>
          </tr>`
        ).join("") || `<tr><td colspan="4" style="color:#94a3b8;">No scans recorded yet.</td></tr>`;

        document.getElementById("telemetryBody").innerHTML = (d.telemetry_events || []).map((e) =>
          `<tr>
            <td><span class="badge">${esc(e.event_type)}</span></td>
            <td>${esc(e.client_name || e.user_mobile || "Client")}</td>
            <td class="mono">${esc(e.target_name || "-")}</td>
            <td>${esc(e.threat_score)}/100 • ${esc(e.ai_reply_summary || e.question || e.error_message || "")}</td>
            <td class="mono">${esc((e.created_at || "").slice(0, 19))}</td>
          </tr>`
        ).join("") || `<tr><td colspan="5" style="color:#94a3b8;">No live telemetry events yet.</td></tr>`;

        renderLicenses(d.vip_license_keys || []);

        document.getElementById("secEventsBody").innerHTML = (d.security_events || []).map((ev) =>
          `<tr>
            <td><span class="badge crit">${esc(ev.event_type)}</span></td>
            <td class="mono">${esc(ev.source_ip)}</td>
            <td class="mono">${esc(ev.target_or_path)}</td>
            <td>${esc(ev.detail)}</td>
            <td class="mono">${esc((ev.created_at || "").slice(0, 19))}</td>
          </tr>`
        ).join("") || `<tr><td colspan="5" style="color:#00f5a0;">Zero security/lockout/SSRF blocks recorded.</td></tr>`;

        document.getElementById("redAlertsBody").innerHTML = (d.red_alerts || []).map((a) =>
          `<tr>
            <td class="mono">${esc(a.target_name)}</td>
            <td>${esc(a.user_name)} (${esc(a.user_mobile)})</td>
            <td><span class="badge ${a.security_score < 60 ? 'crit' : 'warn'}">${esc(a.security_score)}/100</span></td>
            <td>C:${esc(a.critical_count)} H:${esc(a.high_count)}</td>
            <td class="mono">${esc((a.created_at || "").slice(0, 19))}</td>
          </tr>`
        ).join("") || `<tr><td colspan="5" style="color:#94a3b8;">Zero red alerts logged.</td></tr>`;

        renderExposedKeys(d.exposed_keys || []);

        const rel = d.release_meta || {};
        document.getElementById("releaseSyncBox").innerHTML =
          `<div><strong>Latest GitHub Release:</strong> <span class="badge ok">v${esc(rel.latest_version || "__APP_VER__")}</span></div>` +
          `<div><strong>Client APK URL:</strong> <span class="mono">${esc(rel.client_apk_url || "")}</span></div>` +
          `<div><strong>Admin APK URL:</strong> <span class="mono">${esc(rel.admin_apk_url || "")}</span></div>` +
          `<div><strong>Release Notes:</strong> ${esc(rel.release_notes || "")}</div>`;

        lastConfig = d.admin_config || {};
        const lockEl = document.getElementById("lockStateBadge");
        const isLocked = Boolean(lastConfig.emergency_lockdown);
        lockEl.textContent = isLocked ? "LOCKDOWN ENABLED" : "OPERATIONAL";
        lockEl.className = "badge " + (isLocked ? "crit" : "ok");

        document.getElementById("cfgModel").value = lastConfig.active_ai_model || "gemini-3.5-flash-lite";
        document.getElementById("cfgFreeScans").value = lastConfig.daily_free_scans || 5;
        document.getElementById("cfgLockdown").value = isLocked ? "true" : "false";
        document.getElementById("cfgBanner").value = lastConfig.maintenance_banner || "";

        document.getElementById("keySlotsSummary").innerHTML = (d.key_slots || []).map((s) =>
          `<span class="badge ${s.active ? 'ok' : 'warn'}">Slot ${esc(s.slot)}: ${esc(s.masked)}</span>`
        ).join("");
      };

      const renderLicenses = (list) => {
        document.getElementById("licensesBody").innerHTML = list.map((item) => {
          const active = (item.status || "Active") === "Active";
          const k = item.key || "";
          return `<tr>
            <td class="mono"><strong>${esc(k)}</strong></td>
            <td>${esc(item.plan || "PRO")}</td>
            <td>${esc(item.assigned_to || "-")}</td>
            <td>${esc(item.credits_limit || 50)}</td>
            <td><span class="badge ${active ? 'ok' : 'crit'}">${esc(item.status || "Active")}</span></td>
            <td class="row">
              <button class="btn cyan sm lic-act" data-key="${esc(k)}" data-act="renew">+50 Credits</button>
              <button class="btn ${active ? 'crimson' : 'ok'} sm lic-act" data-key="${esc(k)}" data-act="${active ? 'suspend' : 'activate'}">${active ? 'Revoke' : 'Activate'}</button>
              <button class="btn ghost sm lic-copy" data-key="${esc(k)}" data-plan="${esc(item.plan || 'PRO')}" data-client="${esc(item.assigned_to || '')}">Copy WhatsApp</button>
            </td>
          </tr>`;
        }).join("") || `<tr><td colspan="6" style="color:#94a3b8;">No license keys generated yet.</td></tr>`;
      };

      const renderExposedKeys = (list) => {
        document.getElementById("exposedKeysBody").innerHTML = (list || []).map((k) => {
          const guide = (k.rotation || []).map((r) =>
            `<div style="margin-bottom:4px;">
               <strong>${esc(r.secret_type || "")}</strong>
               ${r.revoke_url ? `<a href="${esc(r.revoke_url)}" target="_blank" rel="noopener noreferrer" style="color:#00d9f5;">Revoke ↗</a>` : ""}
               <div style="color:#cbd5e1;">${esc((r.steps_hi || []).join(" • "))}</div>
             </div>`
          ).join("");
          const badge = (k.severity || "High").toUpperCase() === "CRITICAL" ? "crit" : "warn";
          return `<tr>
            <td><strong>${esc(k.secret_type || "-")}</strong></td>
            <td><span class="badge ${badge}">${esc(k.severity || "High")}</span></td>
            <td class="mono">${esc(k.masked_preview || "-")}</td>
            <td class="mono">${esc((k.exact_location || "").slice(0, 90))}</td>
            <td class="mono">${esc(k.target_name || "-")}</td>
            <td><span class="badge ${k.status === 'Open' ? 'crit' : 'ok'}">${esc(k.status || 'Open')}</span></td>
            <td class="mono">${esc((k.created_at || "").slice(0, 19))}</td>
            <td style="max-width:320px;">${guide || "Manual rotation required"}</td>
          </tr>`;
        }).join("") || `<tr><td colspan="8" style="color:#00f5a0;">No exposed keys detected in scans.</td></tr>`;
      };

      const loadAll = async () => {
        const data = await apiFetch("/api/admin/dashboard-data");
        renderDashboard(data);
      };

      document.getElementById("loginForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const err = document.getElementById("loginErr");
        err.textContent = "";
        adminPin = document.getElementById("pinInput").value.trim();
        try {
          await loadAll();
          document.getElementById("loginView").classList.add("hidden");
          document.getElementById("dashView").classList.remove("hidden");
          toast("Control Panel Unlocked");
        } catch (ex) {
          adminPin = "";
          err.textContent = ex.message;
        }
      });

      document.getElementById("refreshBtn").addEventListener("click", async () => {
        try { await loadAll(); toast("Synced Latest Live Data"); } catch (e) { toast(e.message); }
      });

      document.getElementById("lockBtn").addEventListener("click", () => {
        adminPin = "";
        document.getElementById("pinInput").value = "";
        document.getElementById("dashView").classList.add("hidden");
        document.getElementById("loginView").classList.remove("hidden");
      });

      document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
          document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
          btn.classList.add("active");
          document.getElementById(btn.dataset.tab).classList.remove("hidden");
        });
      });

      document.getElementById("licPlan").addEventListener("change", (e) => {
        const v = e.target.value;
        document.getElementById("licCredits").value = v === "VIP_UNLIMITED" ? "9999" : (v === "PRO" ? "250" : "50");
      });

      document.getElementById("createLicBtn").addEventListener("click", async () => {
        try {
          const plan = document.getElementById("licPlan").value;
          const credits = parseInt(document.getElementById("licCredits").value || "50", 10);
          const client = document.getElementById("licClient").value.trim();
          const res = await apiFetch("/api/admin/license/create", {
            method: "POST",
            body: JSON.stringify({ pin: "", plan, credits_limit: credits, assigned_to: client }),
          });
          toast("License Created: " + res.new_key);
          await loadAll();
        } catch (ex) {
          toast("Error: " + ex.message);
        }
      });

      document.getElementById("licensesBody").addEventListener("click", async (e) => {
        const actBtn = e.target.closest(".lic-act");
        if (actBtn) {
          try {
            await apiFetch("/api/admin/license/toggle", {
              method: "POST",
              body: JSON.stringify({
                pin: "",
                key: actBtn.dataset.key,
                action: actBtn.dataset.act,
                extra_credits: 50,
              }),
            });
            toast("License Updated");
            await loadAll();
          } catch (ex) {
            toast("Error: " + ex.message);
          }
          return;
        }
        const cpBtn = e.target.closest(".lic-copy");
        if (cpBtn) {
          const msg =
            `KavachScan Pro Max License Activated!\n` +
            (cpBtn.dataset.client ? `Client: ${cpBtn.dataset.client}\n` : "") +
            `Plan: ${cpBtn.dataset.plan}\n` +
            `Activation Key: ${cpBtn.dataset.key}\n` +
            `Open App -> Profile / License -> Redeem Key.`;
          navigator.clipboard.writeText(msg).then(() => toast("WhatsApp Activation Message Copied"));
        }
      });

      document.getElementById("saveCfgBtn").addEventListener("click", async () => {
        try {
          await apiFetch("/api/admin/system-config", {
            method: "POST",
            body: JSON.stringify({
              pin: "",
              active_ai_model: document.getElementById("cfgModel").value,
              custom_ai_endpoint: lastConfig.custom_ai_endpoint || "",
              failover_enabled: lastConfig.failover_enabled !== false,
              daily_free_scans: parseInt(document.getElementById("cfgFreeScans").value || "5", 10),
              vip_paywall_enabled: Boolean(lastConfig.vip_paywall_enabled),
              telegram_chat_id: lastConfig.telegram_chat_id || "",
              watchdog_enabled: lastConfig.watchdog_enabled !== false,
              watchdog_targets: lastConfig.watchdog_targets || ["https://example.com"],
              primary_ai_key: document.getElementById("cfgKey1").value.trim(),
              backup_ai_key_2: document.getElementById("cfgKey2").value.trim(),
              backup_ai_key_3: document.getElementById("cfgKey3").value.trim(),
              emergency_lockdown: document.getElementById("cfgLockdown").value === "true",
              maintenance_banner: document.getElementById("cfgBanner").value.trim(),
            }),
          });
          document.getElementById("cfgKey1").value = "";
          document.getElementById("cfgKey2").value = "";
          document.getElementById("cfgKey3").value = "";
          toast("Config Saved & Keys Encrypted at Rest");
          await loadAll();
        } catch (ex) {
          toast("Error: " + ex.message);
        }
      });
    })();
  </script>
</body>
</html>
"""
    return template.replace("__CSP_NONCE__", safe_nonce).replace("__APP_VER__", safe_ver)
