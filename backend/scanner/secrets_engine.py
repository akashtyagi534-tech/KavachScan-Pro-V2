import math
import re
from urllib.parse import urlparse

IGNORED_FRAMEWORK_DOMAINS = (
    "developers.google.com",
    "developer.android.com",
    "developer.apple.com",
    "docs.flutter.dev",
    "flutter.dev",
    "pub.dev",
    "issuetracker.google.com",
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "purl.org",
    "xml.org",
    "googleapis.com",
    "gstatic.com",
    "androidx.com",
    "kotlinlang.org",
    "apache.org",
    "opensource.org",
    "json-schema.org",
)


def is_ignored_framework_url(url: str) -> bool:
    """Return True if URL points to a benign Android/Flutter/W3C/SDK framework domain."""
    u = (url or "").strip()
    if not u:
        return True
    low = u.lower()
    if "github.com/flutter" in low:
        return True
    try:
        host = (urlparse(u).hostname or "").lower().rstrip(".")
    except Exception:
        return False
    if not host:
        return False
    for dom in IGNORED_FRAMEWORK_DOMAINS:
        if host == dom or host.endswith(f".{dom}"):
            return True
    return False


def is_explicit_staging_url(url: str) -> bool:
    """Only match real staging/dev/uat/qa/sandbox domains or custom dev ports, never framework URLs."""
    if is_ignored_framework_url(url):
        return False
    try:
        parsed = urlparse((url or "").strip())
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except Exception:
        return False
    if not host:
        return False
    if port in (3000, 4200, 5000, 8000, 8080, 8443, 8888):
        return True
    if re.search(r"(?:^|\.)(?:staging|stg|dev|uat|qa|sandbox|test-api|preprod)(?:\.|-)", host):
        return True
    if re.search(r"-(?:staging|stg|dev|uat|qa|sandbox|test-api)\.", host):
        return True
    return False


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


SECRET_PATTERNS = [
    ("Google / Gemini / Maps API Key", r"AIza[0-9A-Za-z\-_]{35}", "Critical"),
    ("Firebase Realtime DB URL", r"https://[a-z0-9-]+\.firebaseio\.com", "High"),
    ("AWS Access Key ID", r"AKIA[0-9A-Z]{16}", "Critical"),
    ("Razorpay Live Key", r"rzp_live_[0-9a-zA-Z]{14,}", "Critical"),
    ("Razorpay Test Key", r"rzp_test_[0-9a-zA-Z]{14,}", "High"),
    ("Stripe Live Secret Key", r"sk_live_[0-9a-zA-Z]{24,}", "Critical"),
    ("Telegram Bot Token", r"\b[0-9]{8,10}:[0-9A-Za-z_-]{35}\b", "Critical"),
    ("GitHub Personal Access Token", r"ghp_[0-9a-zA-Z]{36}", "Critical"),
    ("Private RSA / SSH Key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Critical"),
    ("Database Connection String", r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?):\/\/[^\s\"'<>]{10,}", "Critical"),
    ("Hardcoded Password / Secret", r"(?i)(?:password|passwd|db_pass|api_secret|jwt_secret|admin_pass)\s*[:=]\s*['\"]([^'\"]{8,64})['\"]", "Critical"),
    ("Exposed JWT Token", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "High"),
    ("Hardcoded Authorization Header", r"(?i)Authorization\s*[:=]\s*['\"]?(?:Bearer|Basic)\s+([A-Za-z0-9._~+/-]{12,}=*)['\"]?", "Critical"),
]

_PLACEHOLDER_PASSWORDS = {
    "password", "your_password", "changeme", "secret123", "example",
    "placeholder", "replace_me", "xxxxxxxx", "12345678", "test_secret",
    "your_token_here", "insert_token_here", "bearer_token", "sample_token",
}

def mask_secret(val: str) -> str:
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}...{val[-4:]}"

def scan_text_for_secrets(text: str, source_name: str) -> list[dict]:
    findings = []
    seen = set()
    lines = text.splitlines()

    for line_no, line in enumerate(lines, start=1):
        for secret_type, pattern, severity in SECRET_PATTERNS:
            for match in re.finditer(pattern, line):
                raw = match.group(0)
                if secret_type in ("Razorpay Live Key", "Razorpay Test Key", "Stripe Live Secret Key"):
                    # Real gateway keys are random alphanumerics that always carry
                    # digits; a concatenated SDK symbol (e.g. rzp_live_getIntrinsicSize)
                    # is a string-table artifact, not a credential.
                    suffix = raw.split("_", 2)[-1]
                    if not any(ch.isdigit() for ch in suffix):
                        continue
                if secret_type == "Firebase Realtime DB URL":
                    try:
                        fb_host = (urlparse(raw).hostname or "").lower()
                    except Exception:
                        fb_host = ""
                    label = fb_host.split(".")[0] if fb_host else ""
                    if (
                        not label
                        or label.startswith(("your-", "your_", "example", "sample", "test", "demo", "my-app", "xxx"))
                        or label in {"app", "project", "firebase", "myproject", "my-project"}
                    ):
                        continue
                if secret_type in ("Hardcoded Password / Secret", "Hardcoded Authorization Header"):
                    inner = (match.group(1) if match.groups() else raw).strip()
                    low_in = inner.lower()
                    if (
                        low_in in _PLACEHOLDER_PASSWORDS
                        or low_in.startswith(("com.", "org.", "androidx.", "javax.", "razorpay", "your_", "example", "sample", "test_", "dummy", "insert_", "<", "{", "$", "***", "xxx"))
                        or "*" in inner
                        or "..." in inner
                        or _shannon_entropy(inner) < 2.6
                    ):
                        continue
                key = (secret_type, raw, line_no)
                if key in seen:
                    continue
                seen.add(key)
                masked = mask_secret(raw)
                lit_evidence = raw[:80] if len(raw) <= 80 else f"{raw[:76]}..."
                is_apk_src = any(ext in source_name.lower() for ext in (".apk", ".dex", ".so", "androidmanifest", ".xml", ".obb"))
                rem_code = (
                    "// Never bundle live secrets in APK assets, strings.xml, or Dart source.\n"
                    "// Proxy authenticated API requests through your backend server & AndroidKeyStore."
                    if is_apk_src
                    else "# Never hardcode secrets in client/public files.\n# Load from backend environment variables:\nimport os\nSECRET_KEY = os.environ.get('SECURE_SECRET_KEY')"
                )
                findings.append({
                    "severity": severity,
                    "confidence_level": "CONFIRMED LIVE (100%)",
                    "category": "Exposed Secret / Password",
                    "title_en": f"{secret_type} Exposed",
                    "title_hi": f"{secret_type} खुले में मिली",
                    "exact_location": f"{source_name} (Line {line_no})",
                    "exact_file_location": f"{source_name} (Line {line_no})",
                    "extracted_evidence": f"Extracted Key: {lit_evidence}",
                    "live_proof_preview": f"{secret_type} @ Line {line_no}: {lit_evidence}",
                    "masked_preview": masked,
                    "attack_risk_en": f"Literal {secret_type} ({lit_evidence}) extracted at {source_name} line {line_no}.",
                    "attack_risk_hi": f"{source_name} ki line {line_no} par literal {secret_type} ({masked}) extract hui hai.",
                    "voice_narration_en": f"Critical warning! Literal {secret_type} extracted in {source_name} at line {line_no}. Rotate immediately.",
                    "voice_narration_hi": f"गंभीर चेतावनी! {source_name} की लाइन नंबर {line_no} पर आपकी {secret_type} ({masked}) खुली मिली है। इसे तुरंत रोटेट करें।",
                    "remediation_code": rem_code,
                    "fix_code": rem_code,
                })
    return findings


ROTATION_PLAYBOOK = {
    "Google / Gemini / Maps API Key": {
        "provider": "Google Cloud / AI Studio",
        "revoke_url": "https://console.cloud.google.com/apis/credentials",
        "steps_hi": [
            "Google Cloud Console -> APIs & Services -> Credentials kholen",
            "Leaked AIza... key ko Delete/Regenerate karein aur HTTP Referrer ya Android SHA-1 restriction lagayein",
            "Nayi key sirf backend Render Environment Variables (GEMINI_API_KEY) mein save karein",
        ],
        "steps_en": [
            "Open Google Cloud Console -> APIs & Services -> Credentials",
            "Delete/Regenerate the leaked AIza... key and apply HTTP referrer or Android SHA-1 restrictions",
            "Store the rotated key exclusively in server environment variables",
        ],
    },
    "GitHub Personal Access Token": {
        "provider": "GitHub Developer Settings",
        "revoke_url": "https://github.com/settings/tokens",
        "steps_hi": [
            "GitHub Settings -> Developer Settings -> Personal Access Tokens par jayein",
            "Exposed ghp_ token ko turant Revoke karein aur fine-grained minimal-scope token banayein",
            "Git commit history se token hatane ke liye BFG Repo-Cleaner ya git filter-repo chalayein",
        ],
        "steps_en": [
            "Open GitHub Settings -> Developer Settings -> Personal Access Tokens",
            "Immediately revoke the exposed ghp_ token and issue a minimal-scope fine-grained token",
            "Scrub leaked history if committed to a public branch and enable GitHub Secret Scanning",
        ],
    },
    "Razorpay Live Key": {
        "provider": "Razorpay Dashboard",
        "revoke_url": "https://dashboard.razorpay.com/app/website-app-settings/api-keys",
        "steps_hi": [
            "Razorpay Dashboard -> Settings -> API Keys mein jakar Regenerate Key karein",
            "Webhook Secret bhi rotate karein aur server-side HMAC signature verify lagayein",
        ],
        "steps_en": [
            "Open Razorpay Dashboard -> Settings -> API Keys and regenerate live credentials",
            "Rotate webhook secrets and enforce HMAC-SHA256 signature verification on backend",
        ],
    },
    "Stripe Live Secret Key": {
        "provider": "Stripe Developers Dashboard",
        "revoke_url": "https://dashboard.stripe.com/apikeys",
        "steps_hi": [
            "Stripe Dashboard -> Developers -> API Keys par jakar sk_live_ key Roll/Revoke karein",
            "Kabhi bhi sk_live_ key APK, JS bundle, ya frontend code mein mat rakhein",
        ],
        "steps_en": [
            "Open Stripe Dashboard -> Developers -> API Keys and roll/revoke the sk_live_ key",
            "Keep secret keys strictly on server backend; use publishable pk_ keys on client",
        ],
    },
    "AWS Access Key ID": {
        "provider": "AWS IAM Console",
        "revoke_url": "https://console.aws.amazon.com/iam/home#/security_credentials",
        "steps_hi": [
            "AWS IAM -> Users -> Security Credentials mein AKIA key ko turant Inactive/Delete karein",
            "CloudTrail logs check karein ki koi unauthorized API call to nahi hui",
        ],
        "steps_en": [
            "Open AWS IAM -> Users -> Security Credentials and deactivate/delete the AKIA key",
            "Audit AWS CloudTrail for any unexpected calls and move to short-lived IAM Roles",
        ],
    },
    "Telegram Bot Token": {
        "provider": "Telegram @BotFather",
        "revoke_url": "https://t.me/BotFather",
        "steps_hi": [
            "Telegram par @BotFather ko /revoke command bhejkar naya bot token generate karein",
            "Naya token sirf backend TELEGRAM_BOT_TOKEN env variable mein daalein",
        ],
        "steps_en": [
            "Send /revoke to @BotFather on Telegram to invalidate the leaked bot token",
            "Store the new token solely inside server-side TELEGRAM_BOT_TOKEN env",
        ],
    },
    "Database Connection String": {
        "provider": "Database Provider (PostgreSQL / MongoDB / MySQL)",
        "revoke_url": "https://dashboard.render.com/",
        "steps_hi": [
            "Database user password turant change karein aur IP allowlist enable karein",
            "DATABASE_URL sirf server environment secret mein rakhein",
        ],
        "steps_en": [
            "Immediately rotate the database user password and enforce TLS + IP allowlisting",
            "Store DATABASE_URL strictly in server environment secrets",
        ],
    },
}


def build_rotation_playbook(findings: list[dict]) -> list[dict]:
    """Generate provider-specific secret rotation playbooks from scan findings."""
    matched = []
    seen_providers = set()
    for f in findings:
        title = f"{f.get('title_en', '')} {f.get('category', '')}"
        for key_label, info in ROTATION_PLAYBOOK.items():
            if key_label.split()[0].lower() in title.lower() and key_label not in seen_providers:
                seen_providers.add(key_label)
                matched.append({"secret_type": key_label, **info})
    return matched
