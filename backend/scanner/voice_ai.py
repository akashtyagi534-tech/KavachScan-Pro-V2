import base64
import io
import json
import re
import struct
import httpx

from scanner.checks_500_registry import CHECKS_500_BY_ID


PEER_SYSTEM_PERSONA = (
    "Tu KavachScan Pro Max ka sharp, direct aur bharosemand senior Indian cybersecurity architect dost hai. "
    "User kuch bhi pooch sakta hai: scanned website/APK loopholes, Cloudflare/CDN ko attacker kaise bypass/overpass karke origin IP dhoondh sakta hai, "
    "duplicate admin panel kaise jud sakta hai aur usko kaise lock karein, coding help (FastAPI, Node.js, Flutter, Nginx, SQL), ya general security advice. "
    "RULES: (1) KABHI bhi user ka sawaal wapas repeat mat kar ('Dekho bhai, aapne poocha...' ya 'tumhara sawaal...' mat bol). "
    "(2) Sidha crisp point-to-point natural Hinglish mein baat shuru kar. "
    "(3) Jab user 'hacker kaise use kar sakta hai', 'bypass', 'overpass', ya 'demo do' pooche, toh sidha 4-step walkthrough de: "
    "Step 1 (Entry Point) -> Step 2 (Kaise Overpass / Bypass Hoga) -> Step 3 (Final Impact) -> Step 4 (Kaise Lock Karein) + exact defensive code_snippet. "
    "(4) Sirf defensive analysis, conceptual bypass mechanics aur hardening code de — weaponized attack payloads ya exploit commands bilkul mat de."
)

PITCH_SYSTEM_PERSONA = (
    "Tu ek CXO-level Indian Cybersecurity Consultant hai jo business owner / client ko meeting mein samjha raha hai. "
    "Simple Hinglish/English mix mein samjha: (1) Data breach hone par estimated financial loss (₹ INR aur $ USD mein), "
    "(2) India ke DPDP Act 2023 aur CERT-In 6-hour incident reporting compliance impact, "
    "(3) Brand reputation aur duplicate clone risk, aur (4) Turant patch karke 100/100 Security Seal lene ka ROI."
)


def _pcm_to_wav_b64(pcm_bytes: bytes, sample_rate: int = 24000, channels: int = 1, bits: int = 16) -> str:
    """Wrap raw 16-bit PCM audio from Gemini TTS in a standard RIFF WAV container."""
    byte_rate = sample_rate * channels * (bits // 8)
    block_align = channels * (bits // 8)
    data_size = len(pcm_bytes)
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + data_size,
        b"WAVE",
        b"fmt ",
        16,
        1,
        channels,
        sample_rate,
        byte_rate,
        block_align,
        bits,
        b"data",
        data_size,
    )
    return base64.b64encode(header + pcm_bytes).decode("ascii")


async def call_gemini_with_failover(
    keys: list[tuple[int, str]],
    model_name: str,
    contents: list[dict],
    failover_enabled: bool = True,
    system_instruction: str | None = None,
    generation_config: dict | None = None,
) -> dict:
    """Invoke Gemini generateContent across configured key slots with automatic failover."""
    if not keys:
        return {"ok": False, "error": "No AI API keys configured"}

    slots_to_try = keys if failover_enabled else keys[:1]
    effective_model = model_name or "gemini-3.5-flash-lite"
    if effective_model in ("gemini-4-hydrogen", "gemini-2.5-flash"):
        effective_model = "gemini-3.5-flash-lite"

    payload: dict = {"contents": contents}
    if system_instruction:
        payload["systemInstruction"] = {"parts": [{"text": system_instruction}]}
    if generation_config:
        payload["generationConfig"] = generation_config

    last_err = "Unknown AI error"
    async with httpx.AsyncClient(timeout=22.0) as client:
        for slot, api_key in slots_to_try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{effective_model}:generateContent"
            try:
                # Header-based auth keeps keys out of URLs / proxy logs.
                resp = await client.post(url, json=payload, headers={"x-goog-api-key": api_key})
                if resp.status_code == 200:
                    data = resp.json()
                    cands = data.get("candidates") or []
                    if cands:
                        return {
                            "ok": True,
                            "slot_used": slot,
                            "model": effective_model,
                            "raw": data,
                        }
                last_err = f"HTTP {resp.status_code}: {resp.text[:160]}"
            except Exception as e:
                last_err = str(e)[:160]
                continue

    return {"ok": False, "error": last_err}


def _extract_text(raw: dict) -> str:
    try:
        parts = raw["candidates"][0]["content"]["parts"]
        return "\n".join(p["text"] for p in parts if "text" in p).strip()
    except Exception:
        return ""


def _find_chk_items_in_question(question: str) -> list[dict]:
    hits: list[dict] = []
    for num_str in re.findall(r"(?i)\bchk[-\s_]?(\d{1,3})\b", question or ""):
        num = int(num_str)
        if 1 <= num <= 500:
            cid = f"CHK-{num:03d}"
            item = CHECKS_500_BY_ID.get(cid)
            if item and item not in hits:
                hits.append(item)
    return hits[:4]


def _find_best_matching_finding(question: str, findings: list[dict]) -> dict | None:
    if not findings:
        return None
    q_tokens = {w for w in question.lower().replace("/", " ").replace(".", " ").split() if len(w) > 2}
    best_f = None
    best_hits = 0
    for f in findings:
        hay = " ".join([
            str(f.get("title_en", "")),
            str(f.get("title_hi", "")),
            str(f.get("category", "")),
            str(f.get("exact_location", "")),
            str(f.get("attack_risk_en", "")),
        ]).lower()
        hits = sum(1 for tok in q_tokens if tok in hay)
        if hits > best_hits:
            best_hits = hits
            best_f = f
    return best_f or findings[0]


def _build_local_hinglish_fallback(
    question: str,
    target_name: str,
    security_score: int,
    findings: list[dict],
    pitch_mode: bool = False,
    xray_modules: dict | None = None,
) -> tuple[str, str]:
    """Question-aware, non-repetitive warm Hinglish security advisor engine."""
    q_clean = (question or "").strip()
    q_lower = q_clean.lower()
    xm = xray_modules or {}
    rev = xm.get("reverse_engineering") or {}
    perms = rev.get("permissions_found") or xm.get("permissions") or []
    urls = rev.get("extracted_api_urls") or xm.get("api_urls") or []
    flags = rev.get("manifest_flags") or []

    if pitch_mode:
        crit = sum(1 for f in findings if f.get("severity") == "Critical")
        high = sum(1 for f in findings if f.get("severity") == "High")
        est_inr = "₹15 Lakh – ₹1.2 Crore+" if (crit > 0 or high > 0) else "₹2 Lakh – ₹8 Lakh"
        est_usd = "$18,000 – $145,000+" if (crit > 0 or high > 0) else "$2,500 – $10,000"
        ans = (
            f"Namaste! '{target_name}' ka live security audit score {security_score}/100 aaya hai "
            f"({crit} Critical, {high} High risks). Sawaal \"{q_clean or 'Business impact'}\" ke context mein: "
            f"agar koi khuli API ya key breach hoti hai toh estimated impact {est_inr} ({est_usd}) tak ja sakta hai, "
            "aur India ke DPDP Act 2023 + CERT-In 6-hour reporting rules ke tehat heavy compliance penalty aa sakti hai. "
            "KavachScan Fix Pack se aaj hi server JWT lock, headers aur secret rotation apply karke score 100/100 kar sakte hain."
        )
        code = (
            "# Executive Remediation Checklist\n"
            "1. Rotate any exposed API keys / tokens immediately\n"
            "2. Enable Server-Side JWT + RBAC Middleware on /api/*\n"
            "3. Restrict CORS + Enable HSTS, CSP, X-Frame-Options"
        )
        return ans, code

    matched = _find_best_matching_finding(q_clean, findings)
    chk_hits = _find_chk_items_in_question(q_clean)
    if chk_hits:
        parts_txt = []
        for ch in chk_hits:
            parts_txt.append(f"{ch['id']} ({ch['category']}): {ch['title']} [{ch['default_severity']} Risk]")
        joined_chk = " | ".join(parts_txt)
        primary = chk_hits[0]
        ans = (
            f"Dekho bhai, 500-Point Audit Registry mein {joined_chk} check karta hai ki '{target_name}' par "
            f"'{primary['title']}' secure hai ya nahi. Agar yeh fail hota hai toh severity {primary['default_severity']} rehti hai. "
            "Neeche iska ready-to-paste fix patch diya hai — lagakar Audit-500 re-run karo!"
        )
        return ans, str(primary["fix_code"])

    finding_titles = ", ".join(
        str(f.get("title_en") or f.get("title_hi") or "Issue") for f in findings[:3]
    ) or "None"

    if any(k in q_lower for k in ("duplicate", "clone", "admin", "panel", "fake")):
        loc = (matched or {}).get("exact_location", target_name)
        ans = (
            f"'{target_name}' (Score: {security_score}/100) mein duplicate/clone admin panel ka seedha attack flow samjho:\n"
            f"• Step 1 (Entry Point): Attacker browser DevTools ya JS bundle se admin API routes ('{loc}') discover karta hai.\n"
            "• Step 2 (Kaise Overpass Hoga): Agar admin endpoints par sirf frontend login chhupa ho par server-side JWT + role verify miss ho aur CORS wildcard open ho, toh koi bhi external UI seedha API se connect ho jata hai.\n"
            "• Step 3 (Final Impact): Fake clone UI real user/admin database read aur records modify kar sakti hai.\n"
            f"• Step 4 (Kaise Lock Karein): Backend par strict CORS allowlist + `require_master_admin()` RBAC check enforce karo."
        )
        code = (
            "def require_master_admin(user = Depends(verify_jwt)):\n"
            "    if user.get('role') != 'MASTER_ADMIN':\n"
            "        raise HTTPException(status_code=403, detail='Forbidden')\n"
            "    return user"
        )
        return ans, code

    if any(k in q_lower for k in ("cloudflare", "cdn", "waf", "origin", "overpass", "bypass")):
        stack_wt = xm.get("tech_stack_walkthroughs") or []
        cf_item = next((s for s in stack_wt if "cloudflare" in str(s.get("badge", "")).lower() or "cloudfront" in str(s.get("badge", "")).lower()), None)
        if cf_item:
            ans = (
                f"{cf_item['badge']} protection ko bypass karne ka risk Origin-IP discovery se aata hai:\n"
                f"• Step 1 (Entry Point): {cf_item['step_1_entry']}\n"
                f"• Step 2 (Kaise Overpass Hoga): {cf_item['step_2_overpass']}\n"
                f"• Step 3 (Final Impact): {cf_item['step_3_impact']}\n"
                f"• Step 4 (Kaise Lock Karein): {cf_item['step_4_lock']}"
            )
            return ans, str(cf_item.get("fix_code") or "# Restrict origin firewall strictly to Cloudflare IP ranges")
        if any(k in q_lower for k in ("cloudflare", "cdn", "waf", "origin")):
            ans = (
                f"'{target_name}' agar Cloudflare/CDN ke peeche hai toh Origin-IP exposure sabse bada bypass risk hai:\n"
                "• Step 1 (Entry Point): Attacker DNS history, SPF/MX records ya non-proxied subdomains se server ka asli IP dhoondhne ki koshish karta hai.\n"
                "• Step 2 (Kaise Overpass Hoga): Agar server firewall par port 80/443 sab public IPs ke liye khula ho, toh requests Cloudflare ko overpass karke seedhe Origin IP par hit karti hain.\n"
                "• Step 3 (Final Impact): WAF rules, bot filter aur rate-limiting poori tarah bypass ho jate hain.\n"
                "• Step 4 (Kaise Lock Karein): Origin firewall par sirf Cloudflare IPv4/IPv6 ranges whitelist karo aur Authenticated Origin Pulls (mTLS) ON rakho."
            )
            code = (
                "# Nginx + Cloudflare mTLS Origin Lockdown\n"
                "ssl_client_certificate /etc/ssl/certs/cloudflare-origin-pull.pem;\n"
                "ssl_verify_client on;"
            )
            return ans, code

    if any(k in q_lower for k in ("payment", "wallet", "razorpay", "stripe", "upi", "amount", "fee")):
        ans = (
            f"'{target_name}' ke payment/wallet flow mein kabhi frontend amount ya status trust mat karo:\n"
            "• Step 1 (Entry Point): Checkout request client browser/app se server API par jati hai.\n"
            "• Step 2 (Kaise Overpass Hoga): Agar server `req.amount` ya unverified client status maan le, toh modified price bhejkar low payment mein order approve ho sakta hai.\n"
            "• Step 3 (Final Impact): Direct revenue loss aur fraudulent wallet credits.\n"
            "• Step 4 (Kaise Lock Karein): Backend DB se product price calculate karo aur gateway webhook par HMAC-SHA256 verify lagao."
        )
        code = (
            "import hmac, hashlib\n"
            "expected = hmac.new(WEBHOOK_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()\n"
            "if not hmac.compare_digest(expected, x_razorpay_signature):\n"
            "    raise HTTPException(status_code=401, detail='Invalid webhook signature')"
        )
        return ans, code

    if any(k in q_lower for k in ("jwt", "auth", "token", "login", "session", "cookie", "idor", "rbac")):
        ans = (
            f"'{target_name}' mein Session/Auth ya IDOR loophole aise abuse ho sakta hai:\n"
            "• Step 1 (Entry Point): API route JWT header, cookie ya resource ID (`/order/102`) accept karta hai.\n"
            "• Step 2 (Kaise Overpass Hoga): Missing `algorithms=['HS256']`, missing `exp` check, missing `HttpOnly`/`SameSite`, ya ownership guard (`row.owner_id != token.sub`) na hone se unauthorized token ya changed ID server wall overpass kar jata hai.\n"
            "• Step 3 (Final Impact): Dusre users ke records aur admin privilege expose hote hain.\n"
            "• Step 4 (Kaise Lock Karein): Explicit HS256 JWT decode + ownership check aur `HttpOnly; Secure; SameSite=Strict` cookies lagao."
        )
        code = (
            "payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'], options={'require': ['exp', 'sub']})\n"
            "if target_row.owner_id != payload['sub'] and payload.get('role') != 'ADMIN':\n"
            "    raise HTTPException(status_code=403, detail='IDOR Blocked')"
        )
        return ans, code

    if any(k in q_lower for k in ("firebase", "supabase", "database", "db", "sql", "firestore", "bucket", "s3")):
        ans = (
            f"'{target_name}' (Score: {security_score}/100) mein Cloud DB / Storage risk is tarah hota hai:\n"
            "• Step 1 (Entry Point): Client JS ya APK mein Firebase URL, Supabase anon key ya S3 bucket endpoint milta hai.\n"
            "• Step 2 (Kaise Overpass Hoga): Agar Firestore rules ya Supabase RLS permissive hon, toh direct database REST API calls backend auth ko overpass karke rows read kar leti hain.\n"
            "• Step 3 (Final Impact): User PII, tokens aur internal configuration dump ho sakti hai.\n"
            "• Step 4 (Kaise Lock Karein): Firestore par `request.auth != null && request.auth.uid == userId` aur Supabase par strict RLS ON karo."
        )
        code = (
            "// Firestore Secure Rule\n"
            "rules_version = '2';\n"
            "service cloud.firestore {\n"
            "  match /databases/{db}/documents/{userId} {\n"
            "    allow read, write: if request.auth != null && request.auth.uid == userId;\n"
            "  }\n"
            "}"
        )
        return ans, code

    if any(k in q_lower for k in ("apk", "obb", "manifest", "permission", "debug", "backup", "android", "exported", "webview")):
        perm_str = ", ".join(str(p) for p in perms[:5]) or "scanned binary permissions"
        flag_str = ", ".join(str(fl) for fl in flags[:4]) or "manifest flags"
        url_str = ", ".join(str(u) for u in urls[:3]) or target_name
        ans = (
            f"'{target_name}' APK/Binary (Score {security_score}/100) ka risk flow clear hai:\n"
            f"• Step 1 (Entry Point): Decompiled manifest/DEX ({flag_str}; perms: {perm_str}) aur embedded URLs ({url_str}).\n"
            "• Step 2 (Kaise Overpass Hoga): Agar SSL pinning miss ho, `debuggable=true` ho, ya WebView JS bridge open ho, toh MITM proxy ya local backup se API traffic aur runtime state intercept ho sakti hai.\n"
            "• Step 3 (Final Impact): Embedded secrets aur user auth sessions expose hone ka khatra.\n"
            "• Step 4 (Kaise Lock Karein): Release build mein `debuggable=false`, `allowBackup=false`, `usesCleartextTraffic=false` aur `network_security_config.xml` pinning lagao."
        )
        code = (
            '<application android:debuggable="false" android:allowBackup="false"\n'
            '  android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config"/>'
        )
        return ans, code

    if any(k in q_lower for k in ("cors", "header", "hsts", "csp", "ssl", "tls", "https", "xss", "clickjacking")):
        ans = (
            f"'{target_name}' par Browser Security / CORS bypass kaise kaam karta hai:\n"
            "• Step 1 (Entry Point): Server HTTP headers (`Access-Control-Allow-Origin`, HSTS, CSP, X-Frame-Options) browser policy define karte hain.\n"
            "• Step 2 (Kaise Overpass Hoga): Arbitrary Origin reflection ya wildcard CORS + missing CSP/HSTS hone par malicious site victim browser se API responses padh sakti hai ya page iframe mein load kar sakti hai.\n"
            "• Step 3 (Final Impact): Cross-origin user data exposure aur clickjacking / UI redress attack.\n"
            "• Step 4 (Kaise Lock Karein): Strict origin allowlist + HSTS + CSP + `X-Frame-Options: DENY` headers set karo."
        )
        code = (
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
            'add_header X-Frame-Options "DENY" always;\n'
            'add_header X-Content-Type-Options "nosniff" always;'
        )
        return ans, code

    if matched:
        loc = matched.get("exact_location", target_name)
        t_hi = matched.get("title_hi") or matched.get("title_en") or "Exposure"
        wt_txt = matched.get("attack_walkthrough_text") or ""
        risk = matched.get("attack_risk_hi") or matched.get("attack_risk_en") or ""
        fix_code = matched.get("fix_code") or matched.get("remediation_code") or "# Enforce server auth + environment isolation"
        if wt_txt:
            ans = (
                f"'{target_name}' (Score: {security_score}/100) mein `{t_hi}` (`{loc}`) is tarah kaam karta hai:\n"
                f"{wt_txt}\n\n"
                "Neeche diya patch apply karke turant re-scan se lock verify kar lo."
            )
        else:
            ans = (
                f"'{target_name}' (Score: {security_score}/100) mein sabse critical finding `{loc}` par hai: {t_hi}.\n"
                f"Risk Flow: {risk} Overall {len(findings)} active findings detect hui hain ({finding_titles}).\n"
                "Neeche diya fix code lagakar re-scan se verify kar lo."
            )
        return ans, str(fix_code)

    stack_wt = xm.get("tech_stack_walkthroughs") or []
    if stack_wt:
        top_st = stack_wt[0]
        ans = (
            f"'{target_name}' par abhi score {security_score}/100 hai, par detected stack (`{top_st.get('badge')}`) par dhyaan rakhna zaroori hai:\n"
            f"• Step 1 (Entry Point): {top_st.get('step_1_entry')}\n"
            f"• Step 2 (Kaise Overpass Hoga): {top_st.get('step_2_overpass')}\n"
            f"• Step 3 (Final Impact): {top_st.get('step_3_impact')}\n"
            f"• Step 4 (Kaise Lock Karein): {top_st.get('step_4_lock')}"
        )
        return ans, str(top_st.get("fix_code") or "")

    url_hint = f" (discovered APIs: {', '.join(str(u) for u in urls[:3])})" if urls else ""
    ans = (
        f"'{target_name}' ka current security score {security_score}/100 hai{url_hint} aur abhi zero critical findings record hui hain. "
        "Inside-login endpoints check karne ke liye Home screen ke 'Session Vault' mein Bearer JWT/Cookie dalkar Hacker-Eye Deep X-Ray chalao taaki auth-gated IDOR aur header hardening confirm ho sake."
    )
    code = (
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;"
    )
    return ans, code


async def generate_copilot_reply(
    question: str,
    target_name: str,
    target_type: str,
    security_score: int,
    findings: list[dict],
    xray_modules: dict,
    keys: list[tuple[int, str]],
    model_name: str,
    failover_enabled: bool = True,
    pitch_mode: bool = False,
) -> dict:
    system_prompt = PITCH_SYSTEM_PERSONA if pitch_mode else PEER_SYSTEM_PERSONA
    chk_context = _find_chk_items_in_question(question)
    chk_json = json.dumps(chk_context, ensure_ascii=False) if chk_context else "[]"
    user_prompt = (
        f"Target: {target_name} ({target_type}) | Security Score: {security_score}/100\n"
        f"User Question: {question}\n"
        f"Matched 500-Check Registry Items: {chk_json}\n"
        f"Summary Findings ({len(findings)}): {json.dumps(findings[:10], ensure_ascii=False)}\n"
        f"X-Ray & Tech-Stack Walkthrough Context: {json.dumps(xray_modules, ensure_ascii=False)[:2200]}\n\n"
        "Important: Do NOT echo back the user's question ('aapne poocha...'). Dive straight into the answer using the detected tech stack, findings, attack_walkthrough (Step 1 Entry -> Step 2 Overpass/Bypass Risk -> Step 3 Impact -> Step 4 Lock), and exact defensive fix code. "
        "Respond in JSON with exact keys: "
        '{"answer_hinglish": "<natural peer-style Hinglish answer directly addressing the question>", "code_snippet": "<clean defensive fix code>"}'
    )
    ai_res = await call_gemini_with_failover(
        keys=keys,
        model_name=model_name,
        contents=[{"parts": [{"text": user_prompt}]}],
        failover_enabled=failover_enabled,
        system_instruction=system_prompt,
        generation_config={"responseMimeType": "application/json"},
    )
    if ai_res["ok"]:
        raw_txt = _extract_text(ai_res["raw"])
        try:
            parsed = json.loads(raw_txt)
            ans = str(parsed.get("answer_hinglish") or raw_txt).strip()
            code = str(parsed.get("code_snippet") or "").strip()
            return {
                "ok": True,
                "source": "gemini",
                "slot_used": ai_res["slot_used"],
                "model": ai_res["model"],
                "reply": {"answer_hinglish": ans, "code_snippet": code},
            }
        except Exception:
            if raw_txt:
                return {
                    "ok": True,
                    "source": "gemini",
                    "slot_used": ai_res["slot_used"],
                    "model": ai_res["model"],
                    "reply": {"answer_hinglish": raw_txt, "code_snippet": ""},
                }

    ans, code = _build_local_hinglish_fallback(
        question=question,
        target_name=target_name,
        security_score=security_score,
        findings=findings,
        pitch_mode=pitch_mode,
        xray_modules=xray_modules,
    )
    return {
        "ok": True,
        "source": "local_peer_engine",
        "slot_used": 0,
        "model": model_name,
        "reply": {"answer_hinglish": ans, "code_snippet": code},
    }


async def synthesize_indian_male_voice(
    text: str,
    keys: list[tuple[int, str]],
    failover_enabled: bool = True,
    voice_name: str = "Charon",
) -> dict:
    """Generate warm Indian-male Hinglish speech audio via Gemini TTS, with clean client neural TTS fallback."""
    clean_text = text.strip()[:1600]
    if not clean_text:
        return {"ok": False, "detail": "Empty text"}

    tts_prompt = (
        "Read the following Hinglish cybersecurity briefing aloud in a warm, natural, "
        "confident Indian male senior engineer voice (natural pace, friendly brotherly tone, clear Hindi/English pronunciation):\n\n"
        f"{clean_text}"
    )

    if keys:
        slots = keys if failover_enabled else keys[:1]
        async with httpx.AsyncClient(timeout=20.0) as client:
            for slot, api_key in slots:
                url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-tts:generateContent"
                payload = {
                    "contents": [{"parts": [{"text": tts_prompt}]}],
                    "generationConfig": {
                        "responseModalities": ["AUDIO"],
                        "speechConfig": {
                            "voiceConfig": {
                                "prebuiltVoiceConfig": {"voiceName": voice_name}
                            }
                        },
                    },
                }
                try:
                    resp = await client.post(url, json=payload, headers={"x-goog-api-key": api_key})
                    if resp.status_code == 200:
                        data = resp.json()
                        parts = data["candidates"][0]["content"]["parts"]
                        for p in parts:
                            inline = p.get("inlineData") or p.get("inline_data")
                            if inline and inline.get("data"):
                                mime = inline.get("mimeType") or inline.get("mime_type") or "audio/pcm"
                                raw_b64 = inline["data"]
                                if "pcm" in mime.lower() or "l16" in mime.lower():
                                    raw_bytes = base64.b64decode(raw_b64)
                                    wav_b64 = _pcm_to_wav_b64(raw_bytes)
                                    return {
                                        "ok": True,
                                        "mode": "gemini_native_audio",
                                        "slot_used": slot,
                                        "voice": voice_name,
                                        "mime_type": "audio/wav",
                                        "audio_base64": wav_b64,
                                        "text": clean_text,
                                    }
                                return {
                                    "ok": True,
                                    "mode": "gemini_native_audio",
                                    "slot_used": slot,
                                    "voice": voice_name,
                                    "mime_type": mime,
                                    "audio_base64": raw_b64,
                                    "text": clean_text,
                                }
                except Exception:
                    continue

    # Clean fallback instructing client neural TTS (hi-IN male voice parameters)
    return {
        "ok": True,
        "mode": "client_tts_fallback",
        "voice": "hi-IN-MadhurNeural",
        "locale": "hi-IN",
        "pitch": 0.95,
        "speech_rate": 0.48,
        "audio_base64": "",
        "text": clean_text,
    }


async def process_voice_question(
    audio_bytes: bytes | None,
    mime_type: str,
    transcript_hint: str,
    target_name: str,
    target_type: str,
    security_score: int,
    findings: list[dict],
    xray_modules: dict,
    keys: list[tuple[int, str]],
    model_name: str,
    failover_enabled: bool = True,
    pitch_mode: bool = False,
) -> dict:
    """Two-way voice handler: accepts audio upload or STT transcript, answers in Hinglish + returns TTS."""
    recognized_text = (transcript_hint or "").strip()

    if audio_bytes and len(audio_bytes) > 64 and keys:
        audio_b64 = base64.b64encode(audio_bytes).decode("ascii")
        mm_prompt = (
            f"Listen to the user's Hindi/Hinglish/English question about target '{target_name}' "
            f"(Score: {security_score}/100, Findings: {json.dumps(findings[:8], ensure_ascii=False)}). "
            "Return JSON: {\"transcript\": \"<what user asked>\", \"answer_hinglish\": \"<peer reply>\", \"code_snippet\": \"<fix code>\"}"
        )
        ai_res = await call_gemini_with_failover(
            keys=keys,
            model_name=model_name,
            contents=[{
                "parts": [
                    {"text": mm_prompt},
                    {"inline_data": {"mime_type": mime_type or "audio/wav", "data": audio_b64}},
                ]
            }],
            failover_enabled=failover_enabled,
            system_instruction=PITCH_SYSTEM_PERSONA if pitch_mode else PEER_SYSTEM_PERSONA,
            generation_config={"responseMimeType": "application/json"},
        )
        if ai_res["ok"]:
            raw_txt = _extract_text(ai_res["raw"])
            try:
                parsed = json.loads(raw_txt)
                recognized_text = str(parsed.get("transcript") or recognized_text or "Voice Audit Question")
                ans = str(parsed.get("answer_hinglish") or "").strip()
                code = str(parsed.get("code_snippet") or "").strip()
                tts = await synthesize_indian_male_voice(ans, keys, failover_enabled=failover_enabled)
                return {
                    "ok": True,
                    "transcript": recognized_text,
                    "reply": {"answer_hinglish": ans, "code_snippet": code},
                    "tts": tts,
                }
            except Exception:
                pass

    if not recognized_text:
        recognized_text = "Bhai is target mein sabse bada security risk kya hai aur isko fix kaise karein?"

    copilot = await generate_copilot_reply(
        question=recognized_text,
        target_name=target_name,
        target_type=target_type,
        security_score=security_score,
        findings=findings,
        xray_modules=xray_modules,
        keys=keys,
        model_name=model_name,
        failover_enabled=failover_enabled,
        pitch_mode=pitch_mode,
    )
    ans_text = copilot["reply"]["answer_hinglish"]
    tts = await synthesize_indian_male_voice(ans_text, keys, failover_enabled=failover_enabled)
    return {
        "ok": True,
        "transcript": recognized_text,
        "source": copilot.get("source"),
        "reply": copilot["reply"],
        "tts": tts,
    }


async def test_ai_slots(keys: list[tuple[int, str]], model_name: str) -> dict:
    """Live test of configured Gemini key slots for Master Admin."""
    if not keys:
        return {
            "connected": False,
            "status_label": "No Keys Configured ❌",
            "detail": "Set primary/backup keys in Admin panel or Render Environment Variables.",
        }
    res = await call_gemini_with_failover(
        keys=keys,
        model_name=model_name,
        contents=[{"parts": [{"text": "Reply with exactly: KavachScan AI Online"}]}],
        failover_enabled=True,
    )
    if res["ok"]:
        return {
            "connected": True,
            "status_label": f"Connected ✅ ({res['model']})",
            "used_slot": f"Slot {res['slot_used']}",
            "response_preview": _extract_text(res["raw"])[:80],
        }
    return {
        "connected": False,
        "status_label": "Invalid Key / Quota Exhausted ❌",
        "detail": res.get("error", "Unknown error"),
    }
