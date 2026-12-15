"""KavachScan Pro Max v4.4.0 — APK Structural Reverse-Blueprint & Admin Panel EOF Prompt Synthesizer.

Strictly extracts non-sensitive structural metadata (package name, tech stack, REST/GraphQL
endpoints, public cloud identifiers, SDK integrations, and inferred schema modules) to output a
ready-to-paste `cat << 'EOF'` Admin Panel build prompt for Google AI Studio or Antigravity.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from urllib.parse import urlparse

from scanner.apk_obb_analyzer import _parse_android_manifest
from scanner.secrets_engine import is_ignored_framework_url

_ENDPOINT_PATH_RX = re.compile(
    r"(?<![a-zA-Z0-9._:</])(/(?:api|v[1-4]|graphql|auth|login|register|otp|user|users|profile|account|"
    r"order|orders|cart|checkout|wallet|payout|withdraw|transaction|txns|payment|invoice|"
    r"banner|content|cms|config|settings|app|admin|notification|notifications|fcm|"
    r"product|products|catalog|booking|bookings|ticket|tickets|support|kyc)"
    r"(?:/[a-zA-Z0-9_./{}-]{1,75})?)"
)

_IGNORED_ENDPOINT_PATHS = {
    "/application",
    "/activity",
    "/service",
    "/receiver",
    "/provider",
    "/manifest",
    "/intent-filter",
    "/app",
}

_FULL_URL_RX = re.compile(r"https?://[a-zA-Z0-9.-]+(?::\d{2,5})?(?:/[a-zA-Z0-9._/?=&{}-]*)?")

_NOISE_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif", ".ttf", ".otf", ".woff",
    ".css", ".mp3", ".mp4", ".so", ".dex", ".arsc", ".class",
)


def _extract_version_from_manifest(manifest_raw: bytes) -> str:
    if not manifest_raw:
        return "1.0.0"
    head = manifest_raw.lstrip()
    if head.startswith((b"<?xml", b"<manifest")):
        txt = manifest_raw.decode("utf-8", errors="ignore")
        m = re.search(r'android:versionName\s*=\s*"([^"]+)"', txt)
        if m:
            return m.group(1).strip()[:32]
    # Scan AXML UTF-8/ASCII versionName patterns cleanly
    try:
        if len(manifest_raw) >= 16 and struct.unpack_from("<H", manifest_raw, 0)[0] == 0x0003:
            root_head = struct.unpack_from("<H", manifest_raw, 2)[0]
            pos = max(8, root_head)
            strings: list[str] = []
            res_ids: list[int] = []
            while pos + 8 <= len(manifest_raw):
                ctype, chead, csize = struct.unpack_from("<HHI", manifest_raw, pos)
                if chead < 8 or csize < 8 or pos + csize > len(manifest_raw):
                    break
                if ctype == 0x0001 and csize >= 28:
                    _, _, _, str_cnt, _, flags, str_start, _ = struct.unpack_from("<HHIIIIII", manifest_raw, pos)
                    is_utf8 = bool(flags & 0x0100)
                    offsets_base = pos + chead
                    pool_base = pos + str_start
                    for idx in range(str_cnt):
                        op = offsets_base + idx * 4
                        if op + 4 > pos + csize:
                            strings.append("")
                            continue
                        rel = struct.unpack_from("<I", manifest_raw, op)[0]
                        p = pool_base + rel
                        if p < pos or p >= pos + csize:
                            strings.append("")
                            continue
                        if is_utf8:
                            p += 2 if (manifest_raw[p] & 0x80) else 1
                            if p >= pos + csize:
                                strings.append("")
                                continue
                            bl = manifest_raw[p]
                            p += 1
                            if bl & 0x80 and p < pos + csize:
                                bl = ((bl & 0x7F) << 8) | manifest_raw[p]
                                p += 1
                            strings.append(manifest_raw[p : min(p + bl, pos + csize)].decode("utf-8", errors="ignore"))
                        else:
                            if p + 2 > pos + csize:
                                strings.append("")
                                continue
                            cl = struct.unpack_from("<H", manifest_raw, p)[0]
                            p += 2
                            if cl & 0x8000 and p + 2 <= pos + csize:
                                cl = ((cl & 0x7FFF) << 16) | struct.unpack_from("<H", manifest_raw, p)[0]
                                p += 2
                            strings.append(manifest_raw[p : min(p + cl * 2, pos + csize)].decode("utf-16-le", errors="ignore"))
                elif ctype == 0x0180:
                    cnt = (csize - chead) // 4
                    res_ids = list(struct.unpack_from(f"<{cnt}I", manifest_raw, pos + chead))
                elif ctype == 0x0102 and pos + chead + 14 <= pos + csize:
                    _, name_idx, attr_start, attr_size, attr_cnt = struct.unpack_from("<iiHHH", manifest_raw, pos + chead)
                    tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                    if tag == "manifest":
                        a_base = pos + chead + attr_start
                        step = max(attr_size, 20)
                        for ai in range(attr_cnt):
                            ap = a_base + ai * step
                            if ap + 20 > pos + csize:
                                break
                            _, an_idx, a_raw, _, _, a_tp, a_data = struct.unpack_from("<iiiHBBI", manifest_raw, ap)
                            attr_nm = strings[an_idx] if 0 <= an_idx < len(strings) else ""
                            attr_id = res_ids[an_idx] if 0 <= an_idx < len(res_ids) else 0
                            if attr_id == 0x0101021C or attr_nm == "versionName":
                                if a_tp == 0x03 and 0 <= a_data < len(strings):
                                    return strings[a_data][:32]
                                if 0 <= a_raw < len(strings) and strings[a_raw]:
                                    return strings[a_raw][:32]
                pos += csize
    except Exception:
        pass
    ascii_text = "".join(chr(b) if 32 <= b <= 126 else "\n" for b in manifest_raw)
    vm = re.search(r"\b(\d+\.\d+(?:\.\d+)?(?:\+\d+)?)\b", ascii_text)
    return vm.group(1) if vm else "1.0.0"


def _infer_admin_modules(
    endpoints: list[str],
    services: list[str],
    manifest_activities: list[str],
) -> list[dict]:
    hay = " ".join(endpoints + services + manifest_activities).lower()
    modules: list[dict] = []

    user_eps = [e for e in endpoints if any(k in e.lower() for k in ("/auth", "/login", "/register", "/user", "/profile", "/account", "/otp", "/kyc"))]
    modules.append({
        "module": "User, Auth & KYC Management",
        "reason": "Core authentication/profile routes detected" if user_eps else "Standard user account & RBAC baseline",
        "endpoints": user_eps[:6] or ["/api/v1/users", "/api/v1/auth/session"],
        "fields": ["id", "full_name", "mobile", "email", "role", "kyc_status", "is_blocked", "created_at"],
    })

    order_eps = [e for e in endpoints if any(k in e.lower() for k in ("/order", "/cart", "/checkout", "/product", "/catalog", "/booking", "/invoice"))]
    if order_eps or any(k in hay for k in ("order", "cart", "product", "checkout", "booking")):
        modules.append({
            "module": "Orders, Catalog & Checkout Manager",
            "reason": "Commerce/booking routes or screen signals matched in APK",
            "endpoints": order_eps[:6] or ["/api/v1/orders", "/api/v1/products"],
            "fields": ["order_id", "user_id", "items_json", "amount_inr", "payment_status", "fulfillment_status", "created_at"],
        })

    wallet_eps = [e for e in endpoints if any(k in e.lower() for k in ("/wallet", "/payout", "/withdraw", "/transaction", "/txn", "/payment", "/razorpay", "/stripe"))]
    if wallet_eps or any(k in hay for k in ("wallet", "payout", "razorpay", "stripe", "phonepe", "paytm", "cashfree")):
        modules.append({
            "module": "Wallet, Payouts & Transactions Ledger",
            "reason": "Wallet/transaction endpoints or payment SDK detected in binary",
            "endpoints": wallet_eps[:6] or ["/api/v1/wallet/ledger", "/api/v1/payouts"],
            "fields": ["txn_id", "user_id", "type", "amount", "currency", "gateway_ref", "status", "settled_at"],
        })

    cms_eps = [e for e in endpoints if any(k in e.lower() for k in ("/banner", "/content", "/cms", "/notification", "/fcm", "/support", "/ticket"))]
    if cms_eps or any(k in hay for k in ("firebase", "fcm", "onesignal", "banner", "notification", "ticket")):
        modules.append({
            "module": "Content, Banners & Push Notification Control",
            "reason": "CMS/Banner routes or FCM/Push SDK detected",
            "endpoints": cms_eps[:6] or ["/api/v1/banners", "/api/v1/notifications/broadcast"],
            "fields": ["id", "title", "image_url", "deep_link", "target_segment", "is_active", "published_at"],
        })

    cfg_eps = [e for e in endpoints if any(k in e.lower() for k in ("/config", "/settings", "/app", "/version", "/feature"))]
    modules.append({
        "module": "App Version, Force-Update & Maintenance Control",
        "reason": "Remote release gating & app runtime configuration",
        "endpoints": cfg_eps[:6] or ["/api/v1/app/live-config", "/api/v1/admin/maintenance"],
        "fields": ["min_supported_version", "latest_version", "apk_download_url", "maintenance_mode", "announcement_banner"],
    })

    modules.append({
        "module": "Admin RBAC, Rate-Limit & Audit Logs",
        "reason": "Mandatory server-side ownership & immutable action history",
        "endpoints": ["/api/admin/audit-logs", "/api/admin/roles"],
        "fields": ["event_id", "actor_admin_id", "action", "target_resource", "source_ip", "timestamp"],
    })
    return modules


def generate_apk_admin_blueprint(file_bytes: bytes, filename: str = "target.apk") -> dict:
    """Inspect an APK archive structurally and synthesize a cat << 'EOF' Admin Panel Master Prompt."""
    if not file_bytes or not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        raise ValueError("Uploaded file is not a valid APK / ZIP archive")

    package_name = "com.app.mobile"
    app_version = "1.0.0"
    native_libs: list[str] = []
    dex_files: list[str] = []
    manifest_activities: list[str] = []
    base_urls: list[str] = []
    extracted_endpoints: list[str] = []
    backend_services: list[str] = []

    def _add_service(label: str):
        if label not in backend_services:
            backend_services.append(label)

    with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
        names = zf.namelist()
        for m in names:
            lm = m.lower()
            if lm.endswith(".so"):
                native_libs.append(m)
            elif lm.endswith(".dex"):
                dex_files.append(m)

        if "AndroidManifest.xml" in names:
            m_raw = zf.read("AndroidManifest.xml")
            parsed_m = _parse_android_manifest(m_raw)
            if parsed_m.get("package"):
                package_name = str(parsed_m["package"]).strip()
            app_version = _extract_version_from_manifest(m_raw)
            for comp in parsed_m.get("exported_components") or []:
                manifest_activities.append(str(comp.get("name") or ""))

        scanned_native = 0
        for member in names:
            lm = member.lower()
            is_so = lm.endswith(".so")
            is_dex = lm.endswith(".dex")
            if is_so:
                if "libflutter.so" in lm and "arm64-v8a" not in lm:
                    continue
                if scanned_native >= 6 and "libapp.so" not in lm:
                    continue
                scanned_native += 1
            if not lm.endswith((".dex", ".xml", ".json", ".properties", ".ini", ".yaml", ".yml", ".js", ".so")):
                continue
            try:
                cap = 3_500_000 if ("libapp.so" in lm or is_dex) else 1_200_000
                raw = zf.read(member)[:cap]
                if is_so or is_dex:
                    runs = re.findall(rb"[ -~]{4,220}", raw)
                    text = "\n".join(r.decode("ascii", errors="ignore") for r in runs)
                else:
                    text = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue

            if package_name == "com.app.mobile" and lm == "androidmanifest.xml":
                pm = re.search(r"com\.[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+", text)
                if pm:
                    package_name = pm.group(0)

            for um in _FULL_URL_RX.findall(text):
                if is_ignored_framework_url(um):
                    continue
                low_u = um.lower()
                if any(low_u.split("?")[0].endswith(ext) for ext in _NOISE_EXTENSIONS):
                    continue
                pr = urlparse(um)
                origin = f"{pr.scheme}://{pr.netloc}"
                if origin not in base_urls and len(base_urls) < 12:
                    base_urls.append(origin)
                if "firebaseio.com" in low_u or "firebasedatabase.app" in low_u:
                    _add_service(f"Firebase Realtime DB ({pr.netloc})")
                elif "supabase.co" in low_u:
                    _add_service(f"Supabase REST/Auth ({pr.netloc})")
                elif "amazonaws.com" in low_u or ".s3." in low_u:
                    _add_service(f"AWS Cloud / S3 ({pr.netloc})")
                full_clean = um[:120]
                if full_clean not in extracted_endpoints and len(extracted_endpoints) < 35:
                    extracted_endpoints.append(full_clean)

            text_paths_only = _FULL_URL_RX.sub(" ", text)
            for pm in _ENDPOINT_PATH_RX.findall(text_paths_only):
                clean_p = pm.rstrip(".,;'\")")
                low_p = clean_p.lower()
                if (
                    len(clean_p) >= 5
                    and low_p not in _IGNORED_ENDPOINT_PATHS
                    and not any(low_p.endswith(ext) for ext in _NOISE_EXTENSIONS)
                    and clean_p not in extracted_endpoints
                    and len(extracted_endpoints) < 35
                ):
                    extracted_endpoints.append(clean_p)

            low_t = text[:200_000].lower()
            if "com.google.firebase.messaging" in low_t or "firebase_messaging" in low_t:
                _add_service("Firebase Cloud Messaging (FCM Push)")
            elif "com.google.firebase" in low_t:
                _add_service("Firebase Core / Analytics")
            if "onesignal" in low_t:
                _add_service("OneSignal Push")
            if "com.razorpay" in low_t:
                _add_service("Razorpay Payment Gateway SDK")
            if "com.stripe" in low_t:
                _add_service("Stripe Payments SDK")
            if "phonepe" in low_t:
                _add_service("PhonePe UPI SDK")
            if "cashfree" in low_t:
                _add_service("Cashfree Payments SDK")
            if "socket.io" in low_t or "wss://" in low_t:
                _add_service("WebSockets / Socket.IO Realtime")
            if "graphql" in low_t:
                _add_service("GraphQL API Layer")

    detected_stack: list[str] = []
    if any("libflutter" in x.lower() or "libapp.so" in x.lower() for x in native_libs):
        detected_stack.append("Flutter (Dart AOT libapp.so)")
    if any("libhermes" in x.lower() or "libreactnative" in x.lower() for x in native_libs):
        detected_stack.append("React Native (Hermes JS Engine)")
    if any("libunity" in x.lower() for x in native_libs):
        detected_stack.append("Unity Engine (libunity.so)")
    if dex_files:
        detected_stack.append(f"Android Kotlin/Java DEX ({len(dex_files)} classes.dex)")
    if not detected_stack:
        detected_stack.append("Android APK Archive")

    if not backend_services:
        backend_services.append("Custom HTTPS REST Backend")

    inferred_modules = _infer_admin_modules(extracted_endpoints, backend_services, manifest_activities)

    base_block = "\n".join(f"- {u}" for u in (base_urls[:10] or ["https://api.yourdomain.com"]))
    eps_block = "\n".join(f"- {e}" for e in (extracted_endpoints[:20] or ["/api/v1/auth/login", "/api/v1/users/me", "/api/v1/app/config"]))
    svc_block = "\n".join(f"- {s}" for s in backend_services)
    mod_lines: list[str] = []
    for idx, m in enumerate(inferred_modules, start=1):
        mod_lines.append(
            f"### {idx}. {m['module']}\n"
            f"- **Why Inferred:** {m['reason']}\n"
            f"- **Target Routes:** {', '.join(m['endpoints'])}\n"
            f"- **Schema Fields:** {', '.join(m['fields'])}"
        )
    mod_block = "\n\n".join(mod_lines)

    eof_master_prompt = (
        "cat << 'EOF' > ADMIN_PANEL_PROMPT.md\n"
        f"# MASTER PROMPT: Build Production Admin Control Panel for `{package_name}` (v{app_version})\n\n"
        "You are a Senior Full-Stack & Application Security Architect. Build a complete, responsive,\n"
        f"role-locked Web Admin Panel & Backend API tailored specifically for the Android mobile app `{package_name}`.\n\n"
        "## 1. MOBILE APP TELEMETRY BLUEPRINT (EXTRACTED FROM APK)\n"
        f"- **Source APK:** `{filename}`\n"
        f"- **Android Package:** `{package_name}`\n"
        f"- **App Version:** `{app_version}`\n"
        f"- **Mobile Tech Stack:** {', '.join(detected_stack)}\n\n"
        "## 2. DISCOVERED BASE URLs & API ENDPOINTS\n"
        "### Base API Origins\n"
        f"{base_block}\n\n"
        "### Extracted Mobile API Routes\n"
        f"{eps_block}\n\n"
        "### Integrated Backend Services\n"
        f"{svc_block}\n\n"
        "## 3. REQUIRED ADMIN DASHBOARD MODULES & DATA SCHEMAS\n"
        f"{mod_block}\n\n"
        "## 4. TECHNICAL & SECURITY ARCHITECTURE REQUIREMENTS\n"
        "1. **Frontend Stack:** React / Next.js + Tailwind CSS (dark glassmorphism SaaS layout, mobile-responsive, search + CSV/PDF export).\n"
        "2. **Backend Stack:** FastAPI or Node.js Express + PostgreSQL/SQLite with strict server-side pagination & parameterized queries.\n"
        "3. **Authentication & RBAC Lock:** Constant-time Admin PIN / JWT verification (`HS256` with expiry), `X-Admin-Pin` / `Bearer` guard on every `/api/admin/*` route, 5-attempt 15-min IP brute-force lockout, and immutable `admin_audit_logs`.\n"
        "4. **HTTP & Data Security:** Enforce strict CORS origin allowlist, `Strict-Transport-Security`, `Content-Security-Policy`, `Cache-Control: no-store, private`, and HMAC/AES at-rest encryption for third-party API keys.\n"
        "5. **Deliverables:** Complete database migrations, backend API routers mapped cleanly to every module above, ready-to-run Admin Web UI, and local `uvicorn`/`pnpm` launch verification.\n"
        "EOF"
    )

    ev_str = f"Pkg={package_name} (v{app_version}) | Routes={len(extracted_endpoints)} | Modules={len(inferred_modules)} | Stack={detected_stack[0]}"
    how_sec = (
        f"{filename} ({package_name}) se {len(extracted_endpoints)} structural routes aur {len(inferred_modules)} Admin modules extract ho gaye hain. "
        "Niche diya `cat << 'EOF'` Master Prompt 1-tap copy karke Google AI Studio ya Antigravity mein paste karein."
    )
    summary = f"Extracted {len(extracted_endpoints)} route(s), {len(backend_services)} service(s) -> Synthesized {len(inferred_modules)}-module EOF Admin Prompt."

    pdf_finding = {
        "severity": "Info",
        "confidence_level": "ADVISORY / HARDENING TIP",
        "category": "APK Admin Blueprint & EOF Prompt",
        "title_en": f"Admin Panel Architecture Blueprint Generated ({package_name})",
        "title_hi": f"APK Admin Panel EOF Master Prompt Taiyar ({package_name})",
        "exact_location": f"{filename} -> AndroidManifest.xml / classes.dex",
        "exact_file_location": f"{filename} -> AndroidManifest.xml / classes.dex",
        "exact_entry_point": f"{filename} ({len(extracted_endpoints)} routes mapped -> {len(inferred_modules)} modules)",
        "extracted_evidence": ev_str[:220],
        "how_to_secure_hinglish": how_sec,
        "hacker_usage_hinglish": "Structural API route mapping help karti hai ki mobile app ke har endpoint ke peeche server-side Admin RBAC aur rate-limit lagaya jaye.",
        "safe_poc_command": f"unzip -l '{filename}' | head -n 25",
        "live_proof_preview": ev_str[:200],
        "attack_risk_en": summary,
        "attack_risk_hi": how_sec,
        "remediation_code": eof_master_prompt[:1800],
        "fix_code": eof_master_prompt,
        "developer_ready_patch": eof_master_prompt,
    }

    return {
        "ok": True,
        "tool_id": "admin_blueprint_gen",
        "title": f"Admin Panel EOF Prompt ({package_name})",
        "severity": "Info",
        "confidence_level": "ADVISORY / HARDENING TIP",
        "filename": filename,
        "package_name": package_name,
        "app_version": app_version,
        "detected_stack": detected_stack,
        "base_urls": base_urls,
        "extracted_endpoints": extracted_endpoints,
        "backend_services": backend_services,
        "inferred_modules": inferred_modules,
        "eof_master_prompt": eof_master_prompt,
        "summary": summary,
        "exact_entry_point": pdf_finding["exact_entry_point"],
        "exact_file_location": pdf_finding["exact_file_location"],
        "extracted_evidence": ev_str[:220],
        "how_to_secure_hinglish": how_sec,
        "fix_patch": eof_master_prompt,
        "voice_narration_hi": how_sec,
        "pdf_finding": pdf_finding,
    }
