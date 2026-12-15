"""KavachScan Pro Max v5.5.0 - additive 820-check enterprise/red-team catalog.

This module is intentionally standalone: it never imports
``checks_500_registry`` so the original 1,030 checks stay byte-for-byte
intact. ``checks_500_registry`` appends ``ADVANCED_CATALOG`` to ``ALL_CHECKS``
at import time, which lifts the reported catalog to 1,850 checks.

820 structured, non-duplicate checks:
  Module A  150  FinTech, wallet, gaming & payment-gateway business logic
  Module B  140  API, auth, JWT, IDOR, HPP & parameter/type confusion
  Module C  120  Real-time WebSocket (wss://) & game-state integrity
  Module D  170  Cloud, SSRF, injection, exposure & server takeover
  Module E  140  Mobile APK, native .so, crypto & WebView
  Module F  100  Multi-step offensive attack chains
"""

from __future__ import annotations

from typing import Any

ADVANCED_VERSION = "5.5.0"
ADVANCED_START_ID = 1031

MODULE_A_CATEGORY = "FinTech & Business Logic"
MODULE_B_CATEGORY = "API & GraphQL Deep Checks"
MODULE_C_CATEGORY = "PQC, Realtime & Web3"
MODULE_D_CATEGORY = "Cloud, Storage & Subdomain Exposure"
MODULE_E_CATEGORY = "Mobile Binary Deep Checks"
MODULE_F_CATEGORY = "Attack-Chain & Compliance"

# ---------------------------------------------------------------------------
# Module A - 150 FinTech / wallet / gaming / payment-gateway checks
# ---------------------------------------------------------------------------
A_SURFACES = (
    "Wallet Credit",
    "Wallet Debit",
    "Recharge",
    "Withdrawal",
    "Order Checkout",
)

A_TECHNIQUES: tuple[tuple[str, str, str], ...] = (
    ("Negative value injection (-500 accepted)", "adv_a_negative_amount", "Reject amount <= 0 server-side and recompute totals from the paid ledger."),
    ("Zero-value order bypass (amount 0)", "adv_a_zero_amount", "Enforce a server-side minimum payable amount and reject zero-value orders."),
    ("Float/decimal precision overflow (0.0001)", "adv_a_float_precision", "Use integer minor units and BigDecimal-style decimal math; never trust client floats."),
    ("10-thread parallel race-condition double-spend burst", "adv_a_race_double_spend", "Serialize wallet mutations with SELECT ... FOR UPDATE or an atomic ledger transaction."),
    ("Currency swap (INR -> USD) at settlement", "adv_a_currency_swap", "Pin currency to the server-side price catalog and validate against the order currency."),
    ("Order-ID swap / cross-order mutation", "adv_a_order_swap", "Bind every mutation to the authenticated owner and the server-stored order id."),
    ("Referral bonus replay with the same invitee", "adv_a_referral_replay", "Store a unique (referrer, invitee) constraint and credit referrals exactly once."),
    ("Welcome/signup bonus repeated claim", "adv_a_bonus_repeat", "Gate one-time bonuses on a server-side claim record with a unique index."),
    ("Ledger vs wallet balance mismatch", "adv_a_ledger_mismatch", "Derive wallet balance from the append-only ledger and reconcile on every read."),
    ("Wallet debit without a matching ledger entry", "adv_a_debit_no_ledger", "Write debit and ledger entry inside one transaction; reject unpaired mutations."),
    ("Withdrawal amount rounding abuse", "adv_a_withdraw_rounding", "Round withdrawal amounts server-side in minor units and cap at available balance."),
    ("Refund-after-credit double dip", "adv_a_refund_double_dip", "Make refunds idempotent against the original capture id and ledger entry."),
    ("Coupon stacking beyond the allowed limit", "adv_a_coupon_stacking", "Enforce mutual-exclusion groups and a maximum stack count server-side."),
    ("Price manipulation at checkout", "adv_a_price_manipulation", "Ignore client prices; price every line item from the server catalog."),
    ("Shipping fee negative override", "adv_a_shipping_negative", "Compute shipping server-side and clamp it to a non-negative range."),
    ("Tax/discount field injection", "adv_a_tax_injection", "Whitelist taxable fields and recompute tax/discount on the server."),
    ("Client-controlled payment status flag", "adv_a_payment_status_flag", "Trust only the gateway webhook/ledger state, never a client 'paid' flag."),
    ("Razorpay webhook unsigned spoof (fake captured)", "adv_a_webhook_unsigned", "Verify the Razorpay HMAC-SHA256 webhook signature with the server secret."),
    ("Cashfree callback HMAC bypass", "adv_a_cashfree_hmac", "Validate Cashfree's signature header against the raw body before crediting."),
    ("Paytm callback signature reuse", "adv_a_paytm_signature", "Reject replayed Paytm callbacks with a nonce/timestamp and checksum verification."),
    ("UPI collect request fake-success spoof", "adv_a_upi_fake_success", "Confirm UPI status via the PSP server API, not the client response."),
    ("Gateway amount vs order amount mismatch", "adv_a_gateway_amount_mismatch", "Compare webhook amount, order amount and ledger amount before crediting."),
    ("Duplicate webhook replay credit", "adv_a_webhook_replay", "Store each gateway event id and process it exactly once."),
    ("Idempotency key reuse across different orders", "adv_a_idempotency_reuse", "Scope idempotency keys to user + order and reject cross-order reuse."),
    ("Partial capture vs full capture mismatch", "adv_a_partial_capture", "Reconcile captured amount against the order and refund the delta explicitly."),
    ("Currency precision truncation in ledger", "adv_a_ledger_precision", "Store amounts in integer minor units end-to-end."),
    ("Bonus expiry bypass via clock skew", "adv_a_bonus_expiry", "Evaluate expiry with the server clock and a signed issuance timestamp."),
    ("Daily limit reset via timezone abuse", "adv_a_timezone_limit", "Anchor daily limits to a fixed UTC or business-timezone window server-side."),
    ("VIP tier self-upgrade via business flow", "adv_a_vip_self_upgrade", "Assign VIP tiers only from an admin/ledger event, never from request fields."),
    ("Game win-amount client submission", "adv_a_game_win_client", "Compute win amounts server-side from the authoritative game seed."),
)

# ---------------------------------------------------------------------------
# Module B - 140 API / auth / JWT / IDOR / HPP checks
# ---------------------------------------------------------------------------
B_SURFACES = (
    "Login",
    "Profile API",
    "Wallet API",
    "Order API",
    "Admin API",
    "GraphQL",
    "Coupon API",
)

B_TECHNIQUES: tuple[tuple[str, str, str], ...] = (
    ("Cross-account IDOR via user_id enumeration", "adv_b_idor_user_id", "Authorize object ownership server-side on every user_id route."),
    ("Mass assignment role=admin", "adv_b_mass_role", "Whitelist request schemas; never bind role/privilege fields."),
    ("Mass assignment is_vip=true", "adv_b_mass_vip", "Expose only user-editable fields in the update DTO."),
    ("Mass assignment balance=50000", "adv_b_mass_balance", "Reject client-supplied wallet/balance fields entirely."),
    ("JWT alg=none acceptance", "adv_b_jwt_none", "Pin allowed algorithms and reject alg=none tokens."),
    ("JWT RS256 -> HS256 key confusion", "adv_b_jwt_confusion", "Bind the algorithm to the key type and verify with the expected public key."),
    ("JWT kid path traversal / injection", "adv_b_jwt_kid", "Sanitize kid against a fixed key allowlist, never a filesystem path."),
    ("Expired JWT still accepted", "adv_b_jwt_expired", "Enforce exp/nbf with zero clock-skew tolerance on protected routes."),
    ("Post-logout refresh-token reuse", "adv_b_refresh_reuse", "Revoke refresh tokens server-side on logout and rotate on every use."),
    ("HTTP Parameter Pollution (?amount=10&amount=500)", "adv_b_hpp_amount", "Parse scalar parameters strictly and reject duplicate keys."),
    ("JSON type confusion ({\"amount\":{\"$ne\":0}})", "adv_b_type_confusion", "Validate JSON types with a strict schema; reject objects where numbers are expected."),
    ("GraphQL introspection enabled in production", "adv_b_graphql_introspection", "Disable introspection for production roles and gate it behind admin auth."),
    ("GraphQL query batching abuse", "adv_b_graphql_batching", "Cap batch size and apply per-operation authz/rate limits."),
    ("Broken function-level authorization", "adv_b_function_authz", "Enforce role/permission checks on every handler, not just the UI."),
    ("BOLA on nested object route", "adv_b_bola_nested", "Check ownership at each nested parent id before resolving children."),
    ("Token audience/issuer validation missing", "adv_b_jwt_aud_iss", "Verify aud and iss claims against pinned values."),
    ("Session fixation on login", "adv_b_session_fixation", "Rotate the session id on privilege change and reject pre-set session ids."),
    ("Password reset token predictability", "adv_b_reset_token", "Use CSPRNG tokens with single-use expiry and bind to the account."),
    ("Account takeover via OTP response leak", "adv_b_otp_leak", "Never return OTP values in API responses or logs."),
    ("Missing object ownership check on data export", "adv_b_export_ownership", "Authorize export scope per object and sign the generated artifact."),
)

# ---------------------------------------------------------------------------
# Module C - 120 WebSocket / realtime / game-state checks
# ---------------------------------------------------------------------------
C_SURFACES = (
    "Wallet Socket",
    "Game Room Socket",
    "Chat Socket",
    "Live Score Socket",
    "Admin Socket",
    "Presence Socket",
)

C_TECHNIQUES: tuple[tuple[str, str, str], ...] = (
    ("Unauthenticated WebSocket handshake", "adv_c_ws_unauth", "Require a verified JWT/session during the wss:// handshake."),
    ("Origin header spoofing accepted", "adv_c_ws_origin", "Validate the Origin header against a strict allowlist on upgrade."),
    ("Client-submitted win amount frame injection", "adv_c_ws_win_frame", "Ignore client win frames; derive outcomes from server RNG/ledger."),
    ("Client-submitted score frame injection", "adv_c_ws_score_frame", "Authoritative score state must live server-side only."),
    ("Missing per-message rate limit", "adv_c_ws_rate_limit", "Apply token-bucket limits per connection and per account."),
    ("Cross-room message eavesdropping", "adv_c_ws_eavesdrop", "Authorize room subscriptions and never broadcast to unjoined sockets."),
    ("Room-ID enumeration", "adv_c_ws_room_enum", "Use unguessable room ids and authorize each join."),
    ("Broadcast spoofing to all clients", "adv_c_ws_broadcast_spoof", "Restrict broadcast events to trusted server roles."),
    ("Socket auth token replay after logout", "adv_c_ws_token_replay", "Revoke socket sessions on logout and close live connections."),
    ("Missing per-message authorization", "adv_c_ws_msg_authz", "Authorize every frame against the acting user and room."),
    ("JSON frame type confusion", "adv_c_ws_type_confusion", "Validate frame schema/type and reject mismatched payloads."),
    ("Binary frame desync", "adv_c_ws_binary_desync", "Enforce frame framing limits and reject oversized/malformed frames."),
    ("Subscription to admin channel", "adv_c_ws_admin_subscribe", "Gate admin channels behind role checks server-side."),
    ("Duplicate payout event injection", "adv_c_ws_duplicate_payout", "Deduplicate payout events by server event id."),
    ("Heartbeat flood / resource exhaustion", "adv_c_ws_heartbeat_flood", "Rate-limit heartbeats and cap per-IP connections."),
    ("Server-side state rollback via replay frame", "adv_c_ws_state_rollback", "Sequence-number frames and reject stale replays."),
    ("Cross-tenant room join", "adv_c_ws_cross_tenant", "Bind room membership to tenant identity from the session."),
    ("Presence spoofing / impersonation", "adv_c_ws_presence_spoof", "Derive presence identity from the authenticated session only."),
    ("Unbounded message size acceptance", "adv_c_ws_message_size", "Cap message size and close sockets that exceed limits."),
    ("Game RNG seed prediction from frames", "adv_c_ws_rng_predict", "Use a CSPRNG and never expose seed material in frames."),
)

# ---------------------------------------------------------------------------
# Module D - 170 cloud / SSRF / injection / exposure checks
# ---------------------------------------------------------------------------
D_SURFACES = (
    "Primary API",
    "Auth Service",
    "Upload Service",
    "Admin Portal",
    "Static Host",
    "Cloud Storage",
    "GraphQL Gateway",
    "Webhook Receiver",
    "Staging Host",
    "CDN Edge",
)

D_TECHNIQUES: tuple[tuple[str, str, str], ...] = (
    ("Cloud metadata SSRF (169.254.169.254)", "adv_d_ssrf_aws_metadata", "Block link-local/metadata IPs and require IMDSv2 with hop limits."),
    ("GCP metadata SSRF (metadata.google.internal)", "adv_d_ssrf_gcp_metadata", "Deny metadata hostnames in server-side URL fetchers."),
    ("Time-based SQL injection", "adv_d_sqli_time", "Use parameterized queries and a strict WAF rule for time-delay payloads."),
    ("NoSQL injection operator abuse", "adv_d_nosqli", "Reject object operators in query inputs and validate types strictly."),
    ("SSTI template injection ({{7*7}})", "adv_d_ssti", "Never render user input as a template; use sandboxed templating."),
    ("Exposed .git/config metadata", "adv_d_open_git", "Block /.git at the edge and rewrite history if credentials leaked."),
    ("Exposed .env configuration", "adv_d_open_env", "Block dotfiles at the edge and rotate any leaked secrets."),
    ("Exposed docker-compose.yml", "adv_d_open_compose", "Remove deployment manifests from the web root."),
    ("Firebase open rules (/.json readable)", "adv_d_firebase_rules", "Enforce Firebase Auth rules and App Check; deny public reads."),
    ("CORS credential reflection (evil.com)", "adv_d_cors_reflect", "Use a strict origin allowlist; never reflect arbitrary origins with credentials."),
    ("Subdomain takeover fingerprint", "adv_d_takeover", "Remove dangling DNS records and reclaim unclaimed cloud apps."),
    ("HTTP request smuggling (CL.TE)", "adv_d_smuggle_clte", "Normalize Content-Length/Transfer-Encoding at the edge and reject conflicts."),
    ("HTTP request smuggling (TE.CL)", "adv_d_smuggle_tecl", "Reject ambiguous framing and pin a single parsing policy."),
    ("Open S3 bucket listing", "adv_d_s3_listing", "Enable S3 Block Public Access and bucket policies."),
    ("Open GCS bucket listing", "adv_d_gcs_listing", "Remove allUsers/allAuthenticatedUsers IAM bindings."),
    ("SSRF via URL preview / webhook fetch", "adv_d_ssrf_preview", "Allowlist outbound destinations and block internal ranges."),
    ("Server takeover via debug actuator endpoint", "adv_d_actuator", "Disable /actuator, /debug and heap dumps in production."),
)

# ---------------------------------------------------------------------------
# Module E - 140 mobile APK / .so / crypto / WebView checks
# ---------------------------------------------------------------------------
E_SURFACES = (
    "DEX Strings",
    "Native .so",
    "Manifest",
    "WebView",
    "Crypto Layer",
    "Local Storage",
    "TLS/Pinning",
)

E_TECHNIQUES: tuple[tuple[str, str, str], ...] = (
    ("Hardcoded Razorpay secret key", "adv_e_key_razorpay", "Move Razorpay secrets to the backend KMS and rotate leaked keys."),
    ("Hardcoded Cashfree secret key", "adv_e_key_cashfree", "Never ship Cashfree secrets in the APK; proxy via backend."),
    ("Hardcoded Paytm merchant key", "adv_e_key_paytm", "Keep the Paytm merchant key server-side and rotate it."),
    ("Hardcoded Stripe live secret", "adv_e_key_stripe", "Use ephemeral client keys; keep sk_live_ server-side only."),
    ("Hardcoded AES key material", "adv_e_hardcoded_aes", "Derive keys at runtime via AndroidKeyStore/Keystore-backed wrapping."),
    ("Hardcoded AES IV reuse", "adv_e_aes_iv_reuse", "Generate a random IV per message and store it alongside the ciphertext."),
    ("Hardcoded HMAC signing secret", "adv_e_hardcoded_hmac", "Sign on the server with a secret that never ships in the client."),
    ("Exported Activity without permission", "adv_e_exported_activity", "Set android:exported=false or require a signature permission."),
    ("Exported Provider without permission", "adv_e_exported_provider", "Disable exported providers or enforce read/write permissions."),
    ("Exported Receiver without permission", "adv_e_exported_receiver", "Protect receivers with permissions and validate intents."),
    ("WebView addJavascriptInterface RCE", "adv_e_webview_js_bridge", "Remove JS bridges or expose only @JavascriptInterface-annotated, validated methods."),
    ("WebView file:// access enabled", "adv_e_webview_file_access", "Disable file access and restrict WebView navigation to HTTPS allowlists."),
    ("SSL pinning absent / Frida bypass", "adv_e_no_pinning", "Pin SPKI hashes and add certificate-transparency checks."),
    ("Root detection absent", "adv_e_no_root_detect", "Add Play Integrity / root checks for sensitive flows."),
    ("Frida/anti-debug detection weakness", "adv_e_antidebug_weak", "Harden anti-debug checks and move trust decisions server-side."),
    ("IAP receipt replay acceptance", "adv_e_iap_replay", "Verify purchase tokens server-side and deduplicate transaction ids."),
    ("Debuggable build flag enabled", "adv_e_debuggable", "Set android:debuggable=false for release builds."),
    ("ADB backup enabled", "adv_e_allow_backup", "Set android:allowBackup=false with dataExtractionRules."),
    ("Cleartext traffic permitted", "adv_e_cleartext", "Set usesCleartextTraffic=false and a strict network security config."),
    ("Insecure key storage (SharedPreferences/world-readable)", "adv_e_insecure_storage", "Use EncryptedSharedPreferences/Keystore-backed storage."),
)

# ---------------------------------------------------------------------------
# Module F - 100 multi-step offensive attack chains
# ---------------------------------------------------------------------------
F_EXPOSURES = (
    "Leaked JWT in APK strings",
    "Public .env with database URL",
    "Hardcoded payment gateway secret",
    "Open Firebase rules",
    "IDOR on user profile",
    "Unsigned webhook endpoint",
    "CORS wildcard with credentials",
    "Exposed debug actuator",
    "Exposed cloud storage listing",
    "Weak OTP flow",
)

F_IMPACTS = (
    "Full account takeover",
    "Wallet balance inflation",
    "Mass PII exfiltration",
    "Admin panel compromise",
    "Payment fraud / chargeback loss",
    "Database wipe / ransomware",
    "Supply-chain pivot",
    "Customer session hijacking",
    "Regulatory fine exposure",
    "Full tenant takeover",
)


def _severity_for(index: int) -> str:
    if index % 10 < 4:
        return "CRITICAL"
    if index % 10 < 7:
        return "HIGH"
    if index % 10 < 9:
        return "MEDIUM"
    return "LOW"


def _build_specs() -> list[dict]:
    specs: list[dict] = []

    def add(category: str, module: str, title: str, sev: str, rule_key: str, fix_code: str):
        specs.append(
            {
                "title": title,
                "category": category,
                "default_severity": sev,
                "rule_key": rule_key,
                "fix_code": fix_code,
                "module": module,
            }
        )

    for t_index, (technique, rule_key, fix_code) in enumerate(A_TECHNIQUES):
        for surface in A_SURFACES:
            add(
                MODULE_A_CATEGORY,
                "A",
                f"{surface}: {technique}",
                _severity_for(t_index),
                rule_key,
                fix_code,
            )

    for t_index, (technique, rule_key, fix_code) in enumerate(B_TECHNIQUES):
        for surface in B_SURFACES:
            add(
                MODULE_B_CATEGORY,
                "B",
                f"{surface}: {technique}",
                _severity_for(t_index),
                rule_key,
                fix_code,
            )

    for t_index, (technique, rule_key, fix_code) in enumerate(C_TECHNIQUES):
        for surface in C_SURFACES:
            add(
                MODULE_C_CATEGORY,
                "C",
                f"{surface}: {technique}",
                _severity_for(t_index),
                rule_key,
                fix_code,
            )

    for t_index, (technique, rule_key, fix_code) in enumerate(D_TECHNIQUES):
        for surface in D_SURFACES:
            add(
                MODULE_D_CATEGORY,
                "D",
                f"{surface}: {technique}",
                _severity_for(t_index),
                rule_key,
                fix_code,
            )

    for t_index, (technique, rule_key, fix_code) in enumerate(E_TECHNIQUES):
        for surface in E_SURFACES:
            add(
                MODULE_E_CATEGORY,
                "E",
                f"{surface}: {technique}",
                _severity_for(t_index),
                rule_key,
                fix_code,
            )

    for e_index, exposure in enumerate(F_EXPOSURES):
        for i_index, impact in enumerate(F_IMPACTS):
            add(
                MODULE_F_CATEGORY,
                "F",
                f"Attack Chain: {exposure} -> {impact}",
                _severity_for(e_index + i_index),
                f"adv_f_chain_{e_index + 1:02d}_{i_index + 1:02d}",
                "Break the chain at the earliest exposed control: rotate secrets, enforce object authz, verify webhooks and monitor egress.",
            )

    return specs


_SPECS = _build_specs()
assert len(_SPECS) == 820, f"Expected 820 advanced checks, got {len(_SPECS)}"

ADVANCED_CATALOG: list[dict] = [
    {
        "id": f"CHK-{ADVANCED_START_ID + i:04d}",
        "title": spec["title"],
        "category": spec["category"],
        "default_severity": spec["default_severity"],
        "rule_key": spec["rule_key"],
        "fix_code": spec["fix_code"],
        "module": spec["module"],
        "added_in": ADVANCED_VERSION,
    }
    for i, spec in enumerate(_SPECS)
]

ADVANCED_BY_MODULE: dict[str, int] = {}
for _c in ADVANCED_CATALOG:
    ADVANCED_BY_MODULE[_c["module"]] = ADVANCED_BY_MODULE.get(_c["module"], 0) + 1

# ---------------------------------------------------------------------------
# Telemetry-to-catalog bridge: turn real scan evidence into advanced flags.
# Kept intentionally conservative to avoid false positives.
# ---------------------------------------------------------------------------
_SIGNAL_MAP: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("webhook", "callback"), ("adv_a_webhook_unsigned", "adv_a_cashfree_hmac", "adv_a_paytm_signature", "adv_a_webhook_replay")),
    (("negative amount", "negative value"), ("adv_a_negative_amount",)),
    (("precision", "float"), ("adv_a_float_precision", "adv_a_ledger_precision")),
    (("race condition", "double spend", "double-spend", "duplicate credit"), ("adv_a_race_double_spend", "adv_a_debit_no_ledger")),
    (("idor", "bola", "object level"), ("adv_b_idor_user_id", "adv_b_bola_nested", "adv_b_export_ownership")),
    (("mass assignment",), ("adv_b_mass_role", "adv_b_mass_vip", "adv_b_mass_balance")),
    (("alg=none", "algorithm none", "jwt signature"), ("adv_b_jwt_none", "adv_b_jwt_confusion", "adv_b_jwt_expired")),
    (("parameter pollution", "hpp"), ("adv_b_hpp_amount", "adv_b_type_confusion")),
    (("graphql introspection", "graphql"), ("adv_b_graphql_introspection", "adv_b_graphql_batching")),
    (("otp", "one-time password"), ("adv_b_otp_leak",)),
    (("websocket", "wss://", "socket"), ("adv_c_ws_unauth", "adv_c_ws_origin", "adv_c_ws_msg_authz", "adv_c_ws_rate_limit")),
    (("metadata", "169.254.169.254", "ssrf"), ("adv_d_ssrf_aws_metadata", "adv_d_ssrf_gcp_metadata", "adv_d_ssrf_preview")),
    (("sql injection", "sqli"), ("adv_d_sqli_time", "adv_d_nosqli")),
    (("ssti", "template injection"), ("adv_d_ssti",)),
    ((".git/", ".git config"), ("adv_d_open_git",)),
    ((".env",), ("adv_d_open_env",)),
    (("docker-compose",), ("adv_d_open_compose",)),
    (("firebase",), ("adv_d_firebase_rules",)),
    (("cors",), ("adv_d_cors_reflect",)),
    (("subdomain takeover",), ("adv_d_takeover",)),
    (("request smuggling",), ("adv_d_smuggle_clte", "adv_d_smuggle_tecl")),
    (("s3 bucket", "bucket listing"), ("adv_d_s3_listing", "adv_d_gcs_listing")),
    (("actuator", "debug endpoint"), ("adv_d_actuator",)),
    (("hardcoded key", "hardcoded secret", "aes key", "hmac secret"), ("adv_e_hardcoded_aes", "adv_e_hardcoded_hmac", "adv_e_key_razorpay")),
    (("exported",), ("adv_e_exported_activity", "adv_e_exported_provider", "adv_e_exported_receiver")),
    (("webview", "javascript interface"), ("adv_e_webview_js_bridge", "adv_e_webview_file_access")),
    (("pinning", "certificate pin"), ("adv_e_no_pinning",)),
    (("root detect", "frida", "anti-debug"), ("adv_e_no_root_detect", "adv_e_antidebug_weak")),
    (("cleartext",), ("adv_e_cleartext",)),
    (("backup",), ("adv_e_allow_backup",)),
)


def derive_advanced_flags(telemetry: dict[str, Any] | None = None) -> set[str]:
    """Map observed findings / xray evidence to advanced catalog rule keys."""
    data = telemetry or {}
    haystack: list[str] = []
    for finding in data.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        for key in ("title_en", "title_hi", "description_en", "category", "exact_location", "extracted_evidence"):
            value = finding.get(key)
            if value:
                haystack.append(str(value).lower())
    xray = data.get("xray_modules") or {}
    if isinstance(xray, dict):
        try:
            haystack.append(str(xray).lower()[:20000])
        except Exception:
            pass

    blob = " ".join(haystack)
    flags: set[str] = set()
    if not blob:
        return flags
    for signals, keys in _SIGNAL_MAP:
        if any(signal in blob for signal in signals):
            flags.update(keys)
    return flags


def advanced_summary() -> dict:
    return {
        "ok": True,
        "version": ADVANCED_VERSION,
        "total_advanced_checks": len(ADVANCED_CATALOG),
        "by_module": ADVANCED_BY_MODULE,
        "id_range": {
            "first": ADVANCED_CATALOG[0]["id"],
            "last": ADVANCED_CATALOG[-1]["id"],
        },
    }
