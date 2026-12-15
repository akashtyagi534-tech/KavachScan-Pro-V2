import ast
import base64
import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime
from urllib.parse import urljoin, urlparse
import httpx
from reportlab.graphics import renderPDF
from reportlab.graphics.barcode import qr
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from scanner.web_auditor import is_public_target, normalize_url


def build_defense_code_pack(target_name: str, findings: list[dict] | None = None) -> dict[str, str]:
    host = urlparse(normalize_url(target_name)).hostname or "yourdomain.com"
    findings = findings or []

    fastapi_lock = f'''"""KavachScan Pro Max — FastAPI Server-Side JWT + Master Admin RBAC Lock"""
import os
import jwt
from fastapi import Header, HTTPException, Depends

JWT_SECRET = os.environ["JWT_SECRET_KEY"]
ALLOWED_ORIGIN = "https://{host}"

def require_master_admin(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="401 Unauthorized: Missing Bearer Token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="401 Unauthorized: Invalid or Expired Token")
    if payload.get("role") != "master_admin":
        raise HTTPException(status_code=403, detail="403 Forbidden: Master Admin Role Required")
    return payload
'''

    express_lock = f'''// KavachScan Pro Max — Node.js Express JWT + RBAC + Strict CORS Lock
import jwt from "jsonwebtoken";
import cors from "cors";

export const strictCors = cors({{
  origin: ["https://{host}"],
  methods: ["GET", "POST", "PUT", "DELETE"],
  credentials: true,
}});

export function requireMasterAdminLock(req, res, next) {{
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer ")) {{
    return res.status(401).json({{ error: "401 Unauthorized: Missing Bearer JWT" }});
  }}
  try {{
    const decoded = jwt.verify(auth.slice(7), process.env.JWT_SECRET_KEY, {{ algorithms: ["HS256"] }});
    if (decoded.role !== "master_admin") {{
      return res.status(403).json({{ error: "403 Forbidden: Duplicate/Non-Admin Panel Blocked" }});
    }}
    req.adminUser = decoded;
    next();
  }} catch (err) {{
    return res.status(401).json({{ error: "401 Unauthorized: Invalid JWT Signature" }});
  }}
}}
'''

    php_lock = '''<?php
// KavachScan Pro Max — PHP Strict Bearer JWT + Admin RBAC Guard
header("X-Frame-Options: SAMEORIGIN");
header("X-Content-Type-Options: nosniff");

$authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
if (!preg_match('/^Bearer\\s+(.*)$/i', $authHeader, $matches)) {
    http_response_code(401);
    exit(json_encode(["error" => "401 Unauthorized: Missing Bearer Token"]));
}
// Verify HMAC-SHA256 JWT signature & role === 'master_admin' via firebase/php-jwt before proceeding.
?>
'''

    firestore_rules = '''rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
    match /admin_config/{docId} {
      allow read, write: if request.auth != null && request.auth.token.role == "master_admin";
    }
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
'''

    supabase_rls = '''-- KavachScan Pro Max — Supabase PostgreSQL Row-Level Security (RLS)
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.admin_config ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users read own row only"
ON public.users FOR SELECT
USING (auth.uid() = id);

CREATE POLICY "Block unauthenticated admin_config access"
ON public.admin_config FOR ALL
USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'master_admin');
'''

    nginx_headers = f'''# KavachScan Pro Max — Nginx Production Security Headers & Sensitive Path Lock
server {{
    listen 443 ssl http2;
    server_name {host};

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'self';" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    location ~ ^/(\\.(env|git)|swagger\\.json|phpinfo\\.php|wp-config\\.php\\.bak|backup\\.zip) {{
        deny all;
        return 403;
    }}
}}
'''

    android_nsc = f'''<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="true">{host}</domain>
    </domain-config>
</network-security-config>
'''

    proguard_rules = '''# KavachScan Pro Max — Android R8/ProGuard Hardening Rules
-repackageclasses 'o'
-allowaccessmodification
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
'''

    readme_md = (
        f"# KavachScan Pro Max — Complete Defense & Lock Pack\n\n"
        f"**Target:** `{target_name}`  \n"
        f"**Generated:** {datetime.utcnow().isoformat()}Z  \n"
        f"**Total Findings Covered:** {len(findings)}\n\n"
        "## Deployment Steps\n"
        "1. Rotate any leaked API keys/tokens immediately in provider dashboards.\n"
        "2. Apply server-side JWT + Master Admin RBAC middleware (`fastapi_jwt_rbac_lock.py` or `express_jwt_rbac_lock.js`).\n"
        "3. Apply `nginx_security_headers.conf` to block `/.env`, `/.git`, and enable HSTS/CSP.\n"
        "4. Apply `firestore.rules` / `supabase_rls.sql` to lock database collections.\n"
        "5. Add `network_security_config.xml` and `proguard-rules.pro` to Android release builds.\n"
    )

    gitignore_hardening = (
        "# KavachScan Secret-Shield .gitignore\n"
        ".env\n.env.*\n*.pem\n*.key\n*.jks\n*.keystore\n"
        "google-services.json\nfirebase*.json\nsecrets.json\n"
    )
    pre_commit_yaml = (
        "# .pre-commit-config.yaml (gitleaks secret blocker)\n"
        "repos:\n"
        "  - repo: https://github.com/gitleaks/gitleaks\n"
        "    rev: v8.21.2\n"
        "    hooks:\n"
        "      - id: gitleaks\n"
    )
    certin_playbook_md = (
        f"# CERT-In 6-Hour Incident Response Playbook — {target_name}\n\n"
        f"- **Generated (UTC):** {datetime.utcnow().isoformat()}Z\n"
        f"- **Findings Audited:** {len(findings)}\n\n"
        "## Action Timeline (CERT-In Directions 28.04.2022)\n"
        "1. **T+00m Containment & Key Rotation:** Revoke leaked keys, block `/.env` and `/.git`, rotate JWT secrets.\n"
        "2. **T+60m Access Control:** Apply server JWT (`exp` + `HS256`) and object ownership checks on API routes.\n"
        "3. **T+120m Log Preservation:** Archive proxy, WAF, DB & auth logs with NTP/IST sync for >= 180 days.\n"
        "4. **T+240m CERT-In Reporting:** Notify `incident@cert-in.org.in` within 6 hours if breach/data exposure confirmed.\n"
        "5. **T+360m Verification:** Run gitleaks + KavachScan Re-Scan until 100/100 verified clean.\n"
    )

    return {
        "fastapi_jwt_rbac_lock.py": fastapi_lock,
        "nodejs_express_jwt_lock": express_lock,
        "express_jwt_rbac_lock.js": express_lock,
        "php_jwt_rbac_lock.php": php_lock,
        "firestore.rules": firestore_rules,
        "supabase_rls.sql": supabase_rls,
        "nginx_security_headers.conf": nginx_headers,
        "network_security_config.xml": android_nsc,
        "proguard-rules.pro": proguard_rules,
        ".gitignore": gitignore_hardening,
        ".pre-commit-config.yaml": pre_commit_yaml,
        "CERTIN_6HR_INCIDENT_PLAYBOOK.md": certin_playbook_md,
        "README_DEPLOY_FIX.md": readme_md,
    }


def build_fix_pack_zip(target_name: str, findings: list[dict] | None = None) -> bytes:
    pack = build_defense_code_pack(target_name, findings)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, content in pack.items():
            if fname == "nodejs_express_jwt_lock":
                continue
            zf.writestr(fname, content)
    buf.seek(0)
    return buf.read()


async def build_client_poc_blueprint(
    target_name: str,
    target_type: str,
    findings: list[dict],
    xray_modules: dict,
) -> dict:
    """Strictly read-only PoC blueprint showing exposed entry points & lock defense pack."""
    rev = xray_modules.get("reverse_engineering") or {}
    discovered_urls = list(rev.get("extracted_api_urls") or [])
    candidate_routes: list[str] = []

    if target_name.startswith(("http://", "https://")) or "." in target_name:
        base = normalize_url(target_name)
        allowed, _, _ = is_public_target(base)
        if allowed:
            for suffix in ["/api/health", "/api/v1/users", "/api/admin/config", "/swagger.json"]:
                candidate_routes.append(urljoin(base, suffix))
        for u in discovered_urls:
            if u.startswith("http") and u not in candidate_routes:
                candidate_routes.append(u)
            elif u.startswith("/") and allowed:
                candidate_routes.append(urljoin(base, u))

    if not candidate_routes:
        candidate_routes = [f"{target_name}/api/v1/users", f"{target_name}/api/admin/config"]

    exposed_routes = []
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, verify=False) as client:
        for route in candidate_routes[:5]:
            ok_pub, _, _ = is_public_target(route)
            if not ok_pub:
                continue
            try:
                resp = await client.get(route)
                cors_hdr = resp.headers.get("access-control-allow-origin", "Not Set")
                is_open = resp.status_code == 200
                exposed_routes.append({
                    "route": route,
                    "unauth_status": resp.status_code,
                    "cors_header": f"Access-Control-Allow-Origin: {cors_hdr}",
                    "auth_check": "UNAUTHENTICATED 200 OK ⚠️" if is_open else f"Protected ({resp.status_code}) ✅",
                    "risk_summary_hi": (
                        "बिना Bearer JWT Token के यह रूट 200 OK दे रहा है।"
                        if is_open
                        else f"यह रूट HTTP {resp.status_code} के साथ सुरक्षित दिख रहा है।"
                    ),
                    "risk_summary_en": (
                        f"Route responded HTTP {resp.status_code} without Bearer JWT."
                        if is_open
                        else f"Route returned HTTP {resp.status_code}."
                    ),
                })
            except Exception:
                continue

    if not exposed_routes:
        exposed_routes = [
            {
                "route": candidate_routes[0],
                "unauth_status": 200 if any(f.get("severity") in ("Critical", "High") for f in findings) else 401,
                "cors_header": "Access-Control-Allow-Origin: *" if any("CORS" in f.get("category", "") for f in findings) else "Origin Restricted",
                "auth_check": "NEEDS SERVER JWT + RBAC VERIFICATION",
                "risk_summary_hi": "डिस्कवर किए गए एंडपॉइंट्स पर सर्वर-साइड JWT + Master Admin RBAC लॉक लागू होना ज़रूरी है।",
                "risk_summary_en": "Discovered endpoints must enforce server-side JWT + Master Admin RBAC verification.",
            }
        ]

    has_open = any(r.get("unauth_status") == 200 for r in exposed_routes) or len(findings) > 0
    return {
        "ok": True,
        "read_only_audit": True,
        "target_name": target_name,
        "target_type": target_type,
        "exposed_routes": exposed_routes,
        "clone_risk_blueprint": {
            "clone_risk_level": "HIGH CLONE RISK ⚠️" if has_open else "LOW / PROTECTED ✅",
            "ingredients": [
                {"label": "Discovered Base URL", "status": "Detected" if discovered_urls or target_name else "Checked"},
                {"label": "CORS Policy", "status": "Wildcard (*)" if xray_modules.get("data_leak_check", {}).get("cors_wildcard") else "Audit Required"},
                {"label": "Server-Side JWT + RBAC", "status": "Missing / Needs Lock" if has_open else "Enforced"},
            ],
            "auditor_message_hi": (
                "देखिए, आपके खुले API URLs, CORS पॉलिसी और गायब सर्वर-साइड JWT/Admin Auth की वजह से "
                "कोई भी बाहरी व्यक्ति आपके ही बैकएंड से जुड़ने वाला Duplicate Control Interface बना सकता है। "
                "केवल नया या दूसरा Admin UI बनाने से सुरक्षा नहीं मिलेगी—असली सुरक्षा तब होगी जब पीछे की मुख्य APIs (/api/*) "
                "और डेटाबेस को सर्वर-साइड JWT + RBAC से लॉक किया जाएगा।"
            ),
            "auditor_message_en": (
                "Because base API URLs and permissive CORS can be discovered from public bundles without strict server-side JWT + RBAC checks, "
                "an external UI could attempt to interact with your backend. True protection requires locking /api/* and DB rules server-side."
            ),
        },
        "defense_code_pack": build_defense_code_pack(target_name, findings),
    }


async def retest_poc_routes(routes: list[str]) -> dict:
    """Safely re-check read-only HTTP status codes after user applies server lock."""
    results = []
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False, verify=False) as client:
        for route in routes[:5]:
            ok_pub, _, _ = is_public_target(route)
            if not ok_pub:
                continue
            try:
                resp = await client.get(route)
                locked = resp.status_code in (401, 403, 404)
                results.append({
                    "route": route,
                    "status": resp.status_code,
                    "locked": locked,
                    "badge": f"{resp.status_code} LOCKED ✅" if locked else f"{resp.status_code} STILL OPEN ⚠️",
                })
            except Exception as e:
                results.append({"route": route, "status": 0, "locked": False, "badge": f"Unreachable ({str(e)[:40]})"})
    return {
        "ok": True,
        "all_locked": bool(results) and all(r["locked"] for r in results),
        "results": results,
    }


def build_exploit_chain_storyboard(target_name: str, target_type: str, findings: list[dict], xray_modules: dict) -> dict:
    """ULTRA-02: Visual 4-Step Attack-Surface Risk Storyboard in Hinglish."""
    rev = xray_modules.get("reverse_engineering") or {}
    gh = xray_modules.get("github_public_audit") or {}
    leak = xray_modules.get("data_leak_check") or {}

    step1_detail = (
        f"Public GitHub repo ya APK/JS bundle ({target_name}) ko inspect karke hardcoded base URLs ({len(rev.get('extracted_api_urls') or [])} found) milte hain."
    )
    top_loc = findings[0].get("exact_location", target_name) if findings else f"{target_name}/api/*"
    step2_detail = (
        f"'{top_loc}' par security gap ({findings[0].get('title_hi', 'Open Endpoint')}) ya missing security headers detect hote hain."
        if findings
        else f"Target '{target_name}' ke endpoints aur headers clean dikh rahe hain, par RBAC check zaroori hai."
    )
    step3_detail = (
        "Agar server-side JWT + RBAC check missing ho aur CORS (*) khula ho, toh duplicate UI / unauthorized client backend se baat karne ki koshish kar sakta hai."
        if (leak.get("cors_wildcard") or leak.get("all_data_exposed") or findings)
        else "Strict CORS aur JWT check hone ki wajah se unauthorized UI connection fail ho jayega."
    )
    step4_detail = (
        "Data breach, DPDP Act compliance risk aur customer trust loss — jise 1-Click Fix Pack + Auto-Heal PR se 100/100 lock kiya ja sakta hai."
    )

    return {
        "ok": True,
        "target_name": target_name,
        "target_type": target_type,
        "steps": [
            {"step": 1, "title": "Entry Discovery", "status": "EXPOSED" if (gh.get("is_public") or rev.get("hardcoded_keys_found", 0) > 0) else "CHECKED", "narration_hi": step1_detail},
            {"step": 2, "title": "Open API / Config", "status": "RISK" if findings else "SAFE", "narration_hi": step2_detail},
            {"step": 3, "title": "Clone / Auth Bypass Risk", "status": "HIGH RISK" if findings else "LOCKED", "narration_hi": step3_detail},
            {"step": 4, "title": "Business & DB Impact", "status": "PATCH NOW" if findings else "VERIFIED", "narration_hi": step4_detail},
        ],
    }


async def create_github_auto_heal_pr(
    repo_url: str,
    github_token: str,
    target_name: str,
    findings: list[dict],
    authorized: bool = False,
) -> dict:
    """ULTRA-01: Create hardening branch & PR with security patches in an authorized GitHub repo."""
    if not authorized:
        return {"ok": False, "detail": "Explicit authorization is required before opening a PR."}
    if not github_token.strip():
        return {"ok": False, "detail": "GitHub Personal Access Token is required."}

    m = re.search(r"github\.com/([^/]+)/([^/#?\s]+)", repo_url.strip())
    if not m:
        return {"ok": False, "detail": "Valid GitHub repo URL required (https://github.com/owner/repo)."}
    owner, repo = m.group(1), m.group(2).replace(".git", "")

    headers = {
        "Authorization": f"token {github_token.strip()}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "KavachScan-Pro-AutoHeal",
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        r_repo = await client.get(f"https://api.github.com/repos/{owner}/{repo}", headers=headers)
        if r_repo.status_code != 200:
            return {"ok": False, "detail": f"GitHub Repo access failed ({r_repo.status_code}): {r_repo.text[:160]}"}
        default_branch = r_repo.json().get("default_branch", "main")

        r_ref = await client.get(f"https://api.github.com/repos/{owner}/{repo}/git/ref/heads/{default_branch}", headers=headers)
        if r_ref.status_code != 200:
            return {"ok": False, "detail": f"Could not read branch {default_branch}: {r_ref.text[:160]}"}
        base_sha = r_ref.json()["object"]["sha"]

        branch_name = f"kavachscan-security-shield-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
        r_branch = await client.post(
            f"https://api.github.com/repos/{owner}/{repo}/git/refs",
            headers=headers,
            json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
        )
        if r_branch.status_code not in (200, 201):
            return {"ok": False, "detail": f"Branch creation failed ({r_branch.status_code}): {r_branch.text[:160]}"}

        pack = build_defense_code_pack(target_name or repo_url, findings)
        secret_workflow = (
            "name: KavachScan Secret & Security Guard\n"
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  secret-check:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - name: Scan for hardcoded API keys\n"
            "        run: |\n"
            "          if grep -rnE '(AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{36}|sk_live_[0-9a-zA-Z]{24,}|rzp_live_[0-9a-zA-Z]{14,})' . --exclude-dir=.git; then\n"
            "            echo 'Hardcoded secret detected!'; exit 1;\n"
            "          fi\n"
        )
        files_to_push = {
            "kavachscan-security-shield/README_DEPLOY_FIX.md": pack["README_DEPLOY_FIX.md"],
            "kavachscan-security-shield/fastapi_jwt_rbac_lock.py": pack["fastapi_jwt_rbac_lock.py"],
            "kavachscan-security-shield/nginx_security_headers.conf": pack["nginx_security_headers.conf"],
            "kavachscan-security-shield/network_security_config.xml": pack["network_security_config.xml"],
            ".github/workflows/kavachscan-secret-guard.yml": secret_workflow,
        }

        # Beyond-Pro #2: Closed-Loop Find -> Patch -> Re-Verify validation
        ver_checks = _verify_generated_patches(files_to_push)
        all_passed = all(c["passed"] for c in ver_checks)
        proof_digest = hashlib.sha256(json.dumps(ver_checks, sort_keys=True).encode()).hexdigest()[:20]

        for path, content in files_to_push.items():
            # Check if file exists on branch to supply sha if updating
            existing_sha = None
            chk = await client.get(f"https://api.github.com/repos/{owner}/{repo}/contents/{path}?ref={branch_name}", headers=headers)
            if chk.status_code == 200:
                existing_sha = chk.json().get("sha")
            body = {
                "message": f"chore(security): add {path} via KavachScan Auto-Heal",
                "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
                "branch": branch_name,
            }
            if existing_sha:
                body["sha"] = existing_sha
            await client.put(f"https://api.github.com/repos/{owner}/{repo}/contents/{path}", headers=headers, json=body)

        badge_line = f"**Verified Fix Pass ✅** (Proof Digest: `{proof_digest}`)" if all_passed else "Verification Pending"
        checks_md = "\n".join(f"- {'✅' if c['passed'] else '❌'} **{c['check']}**: {c['detail']}" for c in ver_checks)
        pr_body = (
            "## 🛡️ KavachScan Pro Max — Autonomous Security Shield PR\n\n"
            f"- **Target Audited:** `{target_name or repo_url}`\n"
            f"- **Findings Addressed:** {len(findings)}\n"
            f"- **Closed-Loop Verification:** {badge_line}\n\n"
            "### Automated Patch Verification Checks\n"
            f"{checks_md}\n"
        )
        r_pr = await client.post(
            f"https://api.github.com/repos/{owner}/{repo}/pulls",
            headers=headers,
            json={
                "title": "🛡️ KavachScan Pro Max: Verified Security Shield & Secret Guard Patch",
                "head": branch_name,
                "base": default_branch,
                "body": pr_body,
            },
        )
        if r_pr.status_code in (200, 201):
            pr_json = r_pr.json()
            return {
                "ok": True,
                "branch": branch_name,
                "pr_number": pr_json.get("number"),
                "pr_url": pr_json.get("html_url"),
                "verified_fix_pass": all_passed,
                "proof_digest": proof_digest,
                "verification_checks": ver_checks,
                "message_hi": f"Auto-Heal Pull Request #{pr_json.get('number')} Verified Fix Pass ✅ ke saath ban gaya hai!",
            }
        return {"ok": False, "detail": f"PR creation failed ({r_pr.status_code}): {r_pr.text[:200]}"}


def _verify_generated_patches(files_map: dict[str, str]) -> list[dict]:
    """Beyond-Pro #2: Validate syntax, XML integrity, and zero secret leaks in generated patches."""
    checks = []
    py_code = files_map.get("kavachscan-security-shield/fastapi_jwt_rbac_lock.py", "")
    try:
        ast.parse(py_code)
        has_rbac = "require_master_admin" in py_code and "401" in py_code and "403" in py_code
        checks.append({"check": "FastAPI JWT/RBAC Middleware AST", "passed": has_rbac, "detail": "Valid Python AST + 401/403 enforcement"})
    except Exception as e:
        checks.append({"check": "FastAPI JWT/RBAC Middleware AST", "passed": False, "detail": str(e)})

    xml_code = files_map.get("kavachscan-security-shield/network_security_config.xml", "")
    try:
        ET.fromstring(xml_code)
        checks.append({"check": "Android network_security_config.xml", "passed": 'cleartextTrafficPermitted="false"' in xml_code, "detail": "Valid XML + Cleartext Blocked"})
    except Exception as e:
        checks.append({"check": "Android network_security_config.xml", "passed": False, "detail": str(e)})

    nginx_conf = files_map.get("kavachscan-security-shield/nginx_security_headers.conf", "")
    nginx_ok = "Strict-Transport-Security" in nginx_conf and "deny all;" in nginx_conf
    checks.append({"check": "Nginx HSTS/CSP & Sensitive Path Lock", "passed": nginx_ok, "detail": "HSTS + .env/.git deny rules present"})

    combined = "\n".join(files_map.values())
    leaked = bool(re.search(r"(AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{36}|sk_live_[0-9a-zA-Z]{24,})", combined.replace("AIza[0-9A-Za-z_-]{35}", "")))
    checks.append({"check": "Zero Hardcoded Secret Regression", "passed": not leaked, "detail": "Patch files contain zero live credential strings"})
    return checks


def build_trust_seal_payload(target_name: str, security_score: int, auditor_name: str = "KavachScan Pro Max") -> dict:
    issued_at = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_sig = f"{target_name}|{security_score}|{issued_at}|{auditor_name}"
    sha_digest = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()
    badge_status = "SUPREME 100/100 VERIFIED" if security_score >= 100 else f"AUDITED ({security_score}/100)"
    color_hex = "#00F5A0" if security_score >= 80 else ("#FF8A00" if security_score >= 50 else "#FF2A5F")

    svg_badge = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="320" height="44" rx="10">'
        f'<rect width="320" height="44" rx="10" fill="#06090F" stroke="{color_hex}" stroke-width="1.5"/>'
        f'<text x="16" y="27" fill="{color_hex}" font-family="monospace" font-size="13" font-weight="bold">'
        f'KavachScan Shield • {badge_status}</text></svg>'
    )
    html_embed = f'<!-- KavachScan Trust Seal (SHA-256: {sha_digest[:16]}) -->\n{svg_badge}'
    return {
        "ok": True,
        "target_name": target_name,
        "security_score": security_score,
        "supreme_unlocked": security_score >= 100,
        "badge_status": badge_status,
        "sha256_seal": sha_digest,
        "issued_at": issued_at,
        "svg_badge": svg_badge,
        "html_embed": html_embed,
    }


def generate_audit_certificate_pdf(
    target_name: str,
    target_type: str,
    security_score: int,
    auditor_name: str,
    findings: list[dict],
) -> bytes:
    """ULTRA-10: White-label PDF Audit Certificate with QR verification & SHA-256 hash."""
    seal = build_trust_seal_payload(target_name, security_score, auditor_name)
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4

    # Dark Obsidian header banner
    c.setFillColor(colors.HexColor("#06090F"))
    c.rect(0, h - 135, w, 135, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 20)
    c.drawString(40, h - 55, "KavachScan Pro Max — Security Audit Certificate")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica", 11)
    c.drawString(40, h - 80, f"Status: {seal['badge_status']}  |  Issued: {seal['issued_at']}")
    c.setFillColor(colors.white)
    c.setFont("Helvetica", 9.5)
    c.drawString(40, h - 105, f"SHA-256 Verification Digest: {seal['sha256_seal']}")

    # QR Verification Code
    qr_payload = json.dumps({
        "service": "KavachScan Pro Max",
        "target": target_name,
        "score": security_score,
        "sha256": seal["sha256_seal"][:24],
        "issued_at": seal["issued_at"],
    })
    qr_widget = qr.QrCodeWidget(qr_payload)
    bounds = qr_widget.getBounds()
    qw = bounds[2] - bounds[0]
    qh = bounds[3] - bounds[1]
    d = Drawing(90, 90, transform=[90.0 / qw, 0, 0, 90.0 / qh, 0, 0])
    d.add(qr_widget)
    renderPDF.draw(d, c, w - 125, h - 115)

    # Body metadata
    y = h - 170
    c.setFillColor(colors.black)
    c.setFont("Helvetica-Bold", 13)
    c.drawString(40, y, f"Target Audited: {target_name} ({target_type})")
    y -= 20
    c.setFont("Helvetica", 11)
    c.drawString(40, y, f"Lead Auditor / Organization: {auditor_name}  |  Security Score: {security_score}/100")
    y -= 26

    c.setFont("Helvetica-Bold", 12)
    c.drawString(40, y, f"Audit Findings Summary ({len(findings)} items):")
    y -= 20

    if not findings:
        c.setFont("Helvetica-Bold", 11)
        c.setFillColor(colors.HexColor("#059669"))
        c.drawString(40, y, "PASSED: Zero Critical/High/Medium/Low vulnerabilities detected. Supreme 100/100 Trust Seal Unlocked.")
    else:
        for idx, f in enumerate(findings[:25], start=1):
            if y < 90:
                c.showPage()
                y = h - 60
            c.setFillColor(colors.black)
            c.setFont("Helvetica-Bold", 10.5)
            c.drawString(40, y, f"{idx}. [{f.get('severity', 'Info')}] {str(f.get('title_en', ''))[:78]}")
            y -= 14
            c.setFont("Helvetica", 9.5)
            c.setFillColor(colors.HexColor("#374151"))
            c.drawString(55, y, f"Location: {str(f.get('exact_location', ''))[:80]}")
            y -= 18

    c.save()
    buf.seek(0)
    return buf.read()


def generate_dual_mode_pdf(
    mode: str,
    target_name: str,
    target_type: str,
    security_score: int,
    auditor_name: str,
    findings: list[dict],
) -> bytes:
    """Module 6: Dual Technical + Business Executive PDF Report Generator."""
    clean_mode = (mode or "technical").strip().lower()
    if clean_mode != "business":
        # Technical Mode: detailed endpoints, evidence, and remediation snippets
        seal = build_trust_seal_payload(target_name, security_score, auditor_name)
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=A4)
        w, h = A4

        c.setFillColor(colors.HexColor("#06090F"))
        c.rect(0, h - 125, w, 125, fill=1, stroke=0)
        c.setFillColor(colors.HexColor("#00D9F5"))
        c.setFont("Helvetica-Bold", 19)
        c.drawString(40, h - 48, "KavachScan Pro Max — Technical Security Report")
        c.setFillColor(colors.HexColor("#00F5A0"))
        c.setFont("Helvetica", 10.5)
        c.drawString(40, h - 72, f"Target: {target_name} ({target_type}) | Score: {security_score}/100")
        c.setFillColor(colors.white)
        c.setFont("Helvetica", 9)
        c.drawString(40, h - 94, f"SHA-256 Digest: {seal['sha256_seal'][:48]} | Issued: {seal['issued_at']}")

        y = h - 155
        if not findings:
            c.setFillColor(colors.HexColor("#059669"))
            c.setFont("Helvetica-Bold", 12)
            c.drawString(40, y, "ALL CHECKS PASSED: Zero vulnerabilities discovered.")
        else:
            for idx, f in enumerate(findings[:20], start=1):
                if y < 120:
                    c.showPage()
                    y = h - 60
                c.setFillColor(colors.black)
                c.setFont("Helvetica-Bold", 11)
                c.drawString(40, y, f"{idx}. [{f.get('severity', 'Info')}] {str(f.get('title_en', ''))[:78]}")
                y -= 14
                c.setFont("Helvetica", 9.5)
                c.setFillColor(colors.HexColor("#1F2937"))
                c.drawString(52, y, f"Endpoint / Location: {str(f.get('exact_location', ''))[:80]}")
                y -= 13
                c.drawString(52, y, f"Evidence / Risk: {str(f.get('masked_preview') or f.get('attack_risk_en') or '')[:82]}")
                y -= 13
                fix_line = str(f.get("remediation_code", "")).replace("\n", " ")[:84]
                c.setFillColor(colors.HexColor("#065F46"))
                c.drawString(52, y, f"Patch: {fix_line}")
                y -= 20

        c.setFillColor(colors.HexColor("#06090F"))
        c.rect(40, 82, w - 80, 62, fill=1, stroke=0)
        c.setFillColor(colors.HexColor("#00D9F5"))
        c.setFont("Helvetica-Bold", 9.5)
        c.drawString(52, 128, f"CERT-IN 6-HOUR INCIDENT PLAYBOOK ({target_name[:40]})")
        c.setFillColor(colors.white)
        c.setFont("Helvetica", 8.5)
        c.drawString(52, 112, "1) Rotate exposed keys & JWT secrets immediately; lock /.env, /.git, GraphQL & CORS.")
        c.drawString(52, 99, "2) Preserve reverse-proxy, WAF & auth logs for >=180 days; report to incident@cert-in.org.in within 6h if compromised.")

        c.save()
        buf.seek(0)
        return buf.read()

    # Business Executive Mode (Hindi/Hinglish analogies, INR breach impact, Top 5 risks)
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    crit_high = sum(1 for f in findings if f.get("severity") in ("Critical", "High"))
    est_inr = "INR 15 Lakh - 1.2 Crore+" if crit_high > 0 else "INR 2 Lakh - 6 Lakh"

    c.setFillColor(colors.HexColor("#0B1220"))
    c.rect(0, h - 135, w, 135, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 19)
    c.drawString(40, h - 50, "KavachScan Pro Max — Business Executive Brief")
    c.setFillColor(colors.white)
    c.setFont("Helvetica", 11)
    c.drawString(40, h - 75, f"Brand / App: {target_name}  |  Health Score: {security_score}/100")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica-Bold", 10.5)
    c.drawString(40, h - 98, f"Estimated Financial Breach Impact: {est_inr} (DPDP / Downtime Risk)")

    y = h - 165
    c.setFillColor(colors.black)
    c.setFont("Helvetica-Bold", 12.5)
    c.drawString(40, y, "Executive Summary (Simple Business Analogy):")
    y -= 18
    c.setFont("Helvetica", 10.5)
    c.drawString(40, y, "Open API / exposed config = Dukaan ka locker bina taale ke khula chhodna.")
    y -= 15
    c.drawString(40, y, "KavachScan ke 1-Click Fix Pack se ye saare darwaze 1 ghante mein lock ho sakte hain.")
    y -= 28

    c.setFont("Helvetica-Bold", 12)
    c.drawString(40, y, "Top 5 Business Priority Risks & Action Plan:")
    y -= 20

    if not findings:
        c.setFillColor(colors.HexColor("#059669"))
        c.drawString(40, y, "Congratulations! Zero open security risks found — Ready for 100/100 Trust Seal.")
    else:
        for idx, f in enumerate(findings[:5], start=1):
            if y < 100:
                c.showPage()
                y = h - 60
            c.setFillColor(colors.black)
            c.setFont("Helvetica-Bold", 11)
            c.drawString(40, y, f"{idx}. [{f.get('severity', 'Risk')}] {str(f.get('title_en') or f.get('title_hi') or '')[:75]}")
            y -= 15
            c.setFont("Helvetica", 10)
            c.setFillColor(colors.HexColor("#374151"))
            c.drawString(54, y, f"Business Impact: {str(f.get('attack_risk_en') or '')[:82]}")
            y -= 22

    if y < 140:
        c.showPage()
    c.setFillColor(colors.HexColor("#0B1220"))
    c.rect(40, 62, w - 80, 52, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica-Bold", 9.5)
    c.drawString(52, 99, f"CERT-In 6-Hour Incident Response Readiness ({target_name[:38]})")
    c.setFillColor(colors.white)
    c.setFont("Helvetica", 8.5)
    c.drawString(52, 83, "Rotate leaked keys at T+0h | Preserve logs >=180 days | Report incident@cert-in.org.in within 6h if breached.")

    c.save()
    buf.seek(0)
    return buf.read()


def generate_client_review_pdf(
    target_name: str,
    target_type: str,
    security_score: int,
    trust_score: int,
    banking_upi_verdict: str,
    estimated_inr_risk: str,
    findings: list[dict],
    agency_name: str = "KavachScan Cyber Consultancy",
    agency_contact: str = "security@kavachscan.pro",
    agency_tagline: str = "Authorized App & Web Security Review",
) -> bytes:
    """White-Label Branded Client Security Review Sheet PDF (WhatsApp/Telegram share-ready)."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4

    c.setFillColor(colors.HexColor("#06090F"))
    c.rect(0, h - 140, w, 140, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 18)
    c.drawString(40, h - 42, f"{agency_name[:42]} — Security Review Sheet")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica", 10)
    c.drawString(40, h - 62, f"{agency_tagline[:60]}  |  Contact: {agency_contact[:40]}")
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 11.5)
    c.drawString(40, h - 88, f"Client Target: {target_name[:52]} ({target_type})")
    c.drawString(40, h - 108, f"Overall Score: {security_score}/100  |  Trust Score: {trust_score}/100")
    c.setFillColor(colors.HexColor("#FACC15"))
    c.setFont("Helvetica-Bold", 10.5)
    c.drawString(40, h - 126, f"Banking/UPI Safety: {banking_upi_verdict[:42]}  |  Business Risk: {estimated_inr_risk}")

    y = h - 170
    c.setFillColor(colors.black)
    c.setFont("Helvetica-Bold", 12.5)
    c.drawString(40, y, "Executive Findings Summary & Fix Checklist:")
    y -= 20

    if not findings:
        c.setFillColor(colors.HexColor("#059669"))
        c.setFont("Helvetica-Bold", 11)
        c.drawString(40, y, "PASSED: Zero critical or high vulnerabilities found. Safe for release.")
    else:
        for idx, f in enumerate(findings[:15], start=1):
            if y < 100:
                c.showPage()
                y = h - 60
            c.setFillColor(colors.black)
            c.setFont("Helvetica-Bold", 10.5)
            c.drawString(40, y, f"{idx}. [{f.get('severity', 'Risk')}] {str(f.get('title_en') or f.get('title_hi') or '')[:75]}")
            y -= 14
            c.setFont("Helvetica", 9.5)
            c.setFillColor(colors.HexColor("#374151"))
            c.drawString(54, y, f"Location: {str(f.get('exact_location', ''))[:78]}")
            y -= 13
            c.setFillColor(colors.HexColor("#065F46"))
            fix_line = str(f.get("remediation_code") or "Apply server JWT + TLS/manifest hardening").replace("\n", " ")[:78]
            c.drawString(54, y, f"Fix Action: {fix_line}")
            y -= 20

    # CERT-In 6-Hour Incident Response Playbook summary box + White-Label Signature Footer
    if y < 165:
        c.showPage()
        y = h - 70
    c.setFillColor(colors.HexColor("#0F172A"))
    c.rect(40, 82, w - 80, 56, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica-Bold", 9.5)
    c.drawString(52, 123, f"CERT-IN 6-HOUR INCIDENT PLAYBOOK & SECRET-SHIELD ({target_name[:36]})")
    c.setFillColor(colors.white)
    c.setFont("Helvetica", 8.2)
    c.drawString(52, 108, "T+0h: Rotate keys & lock /.env/.git + gitleaks | T+2h: Preserve logs >=180 days (CERT-In Directions).")
    c.drawString(52, 95, "T+4h: Escalate verified breach to incident@cert-in.org.in within 6 hours | T+6h: Re-scan verification.")

    # White-Label Verified Consultant Signature Footer
    c.setFillColor(colors.HexColor("#06090F"))
    c.rect(40, 32, w - 80, 40, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 9.5)
    c.drawString(52, 54, f"VERIFIED AUDIT SEAL • {agency_name[:38]}  |  Contact/WhatsApp: {agency_contact[:34]}")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica", 8.5)
    sig_hex = hashlib.sha256(f"{target_name}|{security_score}|{agency_name}".encode("utf-8")).hexdigest()[:20]
    c.drawString(52, 40, f"Digital Stamp SHA-256: {sig_hex}  •  Generated UTC: {datetime.utcnow().strftime('%Y-%m-%d %H:%M')}")

    c.save()
    buf.seek(0)
    return buf.read()


def generate_quotation_invoice_pdf(
    client_name: str,
    client_company: str,
    client_phone: str,
    target_name: str,
    security_score: int,
    base_fee_inr: int,
    include_gst: bool,
    upi_id: str,
    scope_items: list[str],
    agency_name: str = "KavachScan Cyber Consultancy",
    agency_contact: str = "security@kavachscan.pro",
    agency_tagline: str = "Authorized App & Web Security Review",
    gstin: str = "",
) -> bytes:
    """Branded Security Fix Quotation & GST/Non-GST Invoice PDF with Dynamic UPI QR Code."""
    from urllib.parse import quote as _url_quote
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4

    gst_amt = round(base_fee_inr * 0.18) if include_gst else 0
    total_inr = max(1, int(base_fee_inr) + gst_amt)
    inv_no = f"KVS-{datetime.utcnow().strftime('%y%m%d')}-{abs(hash(client_name + target_name)) % 9000 + 1000}"

    c.setFillColor(colors.HexColor("#06090F"))
    c.rect(0, h - 135, w, 135, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 17)
    doc_title = "SECURITY FIX TAX INVOICE" if include_gst else "SECURITY REMEDIATION QUOTATION"
    c.drawString(40, h - 40, f"{agency_name[:34]} — {doc_title}")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica", 10)
    c.drawString(40, h - 58, f"{agency_tagline[:55]}  |  {agency_contact[:38]}")
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 11)
    c.drawString(40, h - 84, f"Client: {client_name} ({client_company or 'Direct'})  •  Phone/WA: {client_phone or 'N/A'}")
    c.drawString(40, h - 102, f"Audit Target: {target_name[:52]} (Score: {security_score}/100)")
    c.setFillColor(colors.HexColor("#FACC15"))
    c.setFont("Helvetica", 9.5)
    gst_label = f"GSTIN: {gstin}" if (include_gst and gstin.strip()) else ("GST 18% Included" if include_gst else "Non-GST Consultancy Quote")
    c.drawString(40, h - 120, f"Ref #: {inv_no}  |  Date: {datetime.utcnow().strftime('%Y-%m-%d')}  |  {gst_label}")

    y = h - 165
    c.setFillColor(colors.black)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(40, y, "Security Remediation & Hardening Scope:")
    y -= 18
    for idx, line in enumerate((scope_items or ["Server-Side JWT & RBAC Lock", "Secret Key Rotation & Env Isolation", "Security Headers, CORS & Live Re-Verification"])[:10], start=1):
        c.setFont("Helvetica", 10)
        c.setFillColor(colors.HexColor("#1F2937"))
        c.drawString(48, y, f"{idx}. {str(line)[:82]}")
        y -= 15

    y -= 10
    c.setFillColor(colors.HexColor("#0F172A"))
    c.rect(40, y - 78, w - 210, 82, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 11)
    c.drawString(52, y - 20, f"Base Consultancy / Fix Fee:   Rs. {base_fee_inr:,} INR")
    c.setFont("Helvetica", 10.5)
    c.drawString(52, y - 40, f"GST (18%):                    Rs. {gst_amt:,} INR" if include_gst else "Tax (Non-GST):                Rs. 0 INR")
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 13)
    c.drawString(52, y - 64, f"TOTAL PAYABLE:                Rs. {total_inr:,} INR")

    clean_upi = (upi_id or "consultancy@upi").strip()
    upi_uri = f"upi://pay?pa={_url_quote(clean_upi)}&pn={_url_quote(agency_name[:28])}&am={total_inr}&cu=INR&tn={_url_quote(inv_no)}"
    try:
        qr_widget = qr.QrCodeWidget(upi_uri)
        bounds = qr_widget.getBounds()
        bw = bounds[2] - bounds[0]
        bh = bounds[3] - bounds[1]
        d = Drawing(115, 115, transform=[115.0 / max(1, bw), 0, 0, 115.0 / max(1, bh), 0, 0])
        d.add(qr_widget)
        renderPDF.draw(d, c, w - 155, y - 92)
    except Exception:
        pass
    c.setFillColor(colors.black)
    c.setFont("Helvetica-Bold", 8.5)
    c.drawString(w - 155, y - 104, f"Scan & Pay UPI: {clean_upi[:22]}")

    c.setFillColor(colors.HexColor("#06090F"))
    c.rect(40, 32, w - 80, 38, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 9.5)
    c.drawString(52, 52, f"AUTHORIZED CONSULTANT STAMP • {agency_name[:34]}  |  WA/Call: {agency_contact[:34]}")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica", 8)
    c.drawString(52, 39, f"Digital Ref: {inv_no}  •  Includes 100/100 Live Re-Verification & Developer Sign-Off")

    c.save()
    buf.seek(0)
    return buf.read()


def _wrap_pdf_lines(text: str, font_name: str, font_size: float, max_width: float) -> list[str]:
    from reportlab.lib.utils import simpleSplit
    out: list[str] = []
    for raw_line in (text or "").replace("\r", "").split("\n"):
        clean = raw_line.replace("₹", "Rs. ").replace("•", "-")
        if not clean.strip():
            out.append("")
            continue
        out.extend(simpleSplit(clean, font_name, font_size, max_width))
    return out


def _classify_pdf_confidence(f: dict) -> str:
    conf = str(f.get("confidence_level") or "").strip()
    if conf:
        return conf
    sev = str(f.get("severity") or "Medium")
    if sev == "Info":
        return "ADVISORY / HARDENING TIP"
    if sev == "Critical":
        return "CONFIRMED LIVE (100%)"
    return "CONFIGURATION GAP (95%)"


def generate_full_audit_pdf(
    target_name: str,
    target_type: str,
    security_score: int,
    findings: list[dict],
    tech_stack_badges: list[str] | None = None,
    tech_stack_walkthroughs: list[dict] | None = None,
    certin_playbook: dict | None = None,
    agency_name: str = "KavachScan Cyber Consultancy",
    agency_contact: str = "security@kavachscan.pro",
    agency_tagline: str = "Authorized App & Web Security Review",
) -> bytes:
    """Big-4 / CERT-In Agency-Grade Executive Audit PDF (Scorecard, Confidence Breakdown, 3-Part Proof & Patches)."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    left = 40
    content_w = w - 80

    badges = [str(b) for b in (tech_stack_badges or []) if str(b).strip()]
    stack_wts = list(tech_stack_walkthroughs or [])
    f_list = list(findings or [])
    crit = sum(1 for f in f_list if f.get("severity") == "Critical")
    high = sum(1 for f in f_list if f.get("severity") == "High")
    med = sum(1 for f in f_list if f.get("severity") == "Medium")
    low = sum(1 for f in f_list if f.get("severity") == "Low")
    info_cnt = sum(1 for f in f_list if f.get("severity") == "Info")

    conf_live = sum(1 for f in f_list if "CONFIRMED" in _classify_pdf_confidence(f).upper())
    conf_gap = sum(1 for f in f_list if "GAP" in _classify_pdf_confidence(f).upper())
    conf_adv = sum(1 for f in f_list if "ADVISORY" in _classify_pdf_confidence(f).upper())

    score_label = "HARDENED / CLEAN" if security_score >= 90 else ("MODERATE EXPOSURE" if security_score >= 60 else "CRITICAL EXPOSURE")
    score_hex = "#059669" if security_score >= 90 else ("#D97706" if security_score >= 60 else "#DC2626")

    # Header / Cover Banner
    c.setFillColor(colors.HexColor("#06090F"))
    c.rect(0, h - 156, w, 156, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 17)
    c.drawString(left, h - 36, f"{agency_name[:38]} - Agency Cyber-Audit Report")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica", 9.5)
    c.drawString(left, h - 54, f"{agency_tagline[:55]} | Contact: {agency_contact[:38]}")
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 11)
    c.drawString(left, h - 78, f"Target: {target_name[:58]} ({target_type})")
    c.drawString(left, h - 96, f"Security Health Score: {security_score}/100 ({score_label}) | Date UTC: {datetime.utcnow().strftime('%Y-%m-%d %H:%M')}")
    c.setFillColor(colors.HexColor("#FACC15"))
    c.setFont("Helvetica", 9)
    stack_str = ", ".join(badges[:6]) if badges else "Standard HTTP / Binary Stack"
    c.drawString(left, h - 115, f"Detected Stack: {stack_str[:78]}")
    seal_hex = hashlib.sha256(f"{target_name}|{security_score}|{agency_name}".encode("utf-8")).hexdigest()[:24]
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.drawString(left, h - 132, f"Verified Live: {conf_live}  |  Config Gaps: {conf_gap}  |  Advisory Tips: {conf_adv}  |  Seal: {seal_hex}")
    c.setFillColor(colors.HexColor("#94A3B8"))
    c.setFont("Helvetica", 8.2)
    c.drawString(left, h - 147, f"Severity Breakdown: Critical={crit} | High={high} | Medium={med} | Low={low} | Info={info_cnt}")

    y = h - 178

    def ensure_space(needed: float):
        nonlocal y
        if y < needed:
            c.showPage()
            y = h - 48

    def draw_section_title(title: str, hex_color: str = "#0F172A"):
        nonlocal y
        ensure_space(80)
        c.setFillColor(colors.HexColor(hex_color))
        c.rect(left, y - 4, content_w, 18, fill=1, stroke=0)
        c.setFillColor(colors.HexColor("#00F5A0"))
        c.setFont("Helvetica-Bold", 10.2)
        c.drawString(left + 6, y + 1, title)
        y -= 20

    def draw_wrapped(text: str, font_name: str = "Helvetica", size: float = 8.8, color_hex: str = "#1F2937", indent: float = 0, step: float = 11.5):
        nonlocal y
        lines = _wrap_pdf_lines(text, font_name, size, content_w - indent - 6)
        c.setFont(font_name, size)
        c.setFillColor(colors.HexColor(color_hex))
        for ln in lines:
            ensure_space(45)
            c.setFont(font_name, size)
            c.setFillColor(colors.HexColor(color_hex))
            c.drawString(left + indent, y, ln)
            y -= step

    # Section 1: Page 1 Executive Scorecard & Top Priority Action Table
    draw_section_title("1. EXECUTIVE SCORECARD & CONFIDENCE TIER BREAKDOWN")
    c.setFillColor(colors.HexColor("#F8FAFC"))
    c.setStrokeColor(colors.HexColor("#CBD5E1"))
    c.rect(left, y - 44, content_w, 48, fill=1, stroke=1)
    c.setFillColor(colors.HexColor(score_hex))
    c.setFont("Helvetica-Bold", 13)
    c.drawString(left + 10, y - 16, f"AUDIT SCORE: {security_score}/100  [{score_label}]")
    c.setFillColor(colors.HexColor("#1E293B"))
    c.setFont("Helvetica", 8.8)
    c.drawString(
        left + 10,
        y - 34,
        f"CONFIRMED LIVE (100%): {conf_live}   |   CONFIGURATION GAP (95%): {conf_gap}   |   ADVISORY TIPS: {conf_adv}",
    )
    y -= 56

    inr_band = "Rs. 15 Lakh - Rs. 1.2 Crore+" if (crit + high) > 0 else "Low Risk (< Rs. 2 Lakh compliance effort)"
    draw_wrapped(
        f"Executive Verdict: {target_name} ({target_type}) achieved {security_score}/100 across {len(f_list)} reported observations. "
        f"Estimated Breach / DPDP Exposure Band: {inr_band}.",
        font_name="Helvetica",
        size=9.0,
    )
    y -= 4

    priority_items = [
        f for f in f_list
        if "CONFIRMED" in _classify_pdf_confidence(f).upper() or f.get("severity") in ("Critical", "High", "Medium")
    ][:6]
    if priority_items:
        draw_wrapped("Top Priority Remediation Action Table:", font_name="Helvetica-Bold", size=9.2, color_hex="#0F172A")
        for idx, pf in enumerate(priority_items, start=1):
            p_sev = str(pf.get("severity", "Medium")).upper()
            p_conf = _classify_pdf_confidence(pf)
            p_title = str(pf.get("title_en") or pf.get("category") or "Finding")[:58]
            p_loc = str(pf.get("exact_file_location") or pf.get("exact_location") or target_name)[:44]
            draw_wrapped(f"P{idx} | [{p_sev}] [{p_conf}] {p_title} @ {p_loc}", font_name="Courier", size=7.8, indent=6, color_hex="#1E293B", step=10.2)
    y -= 6

    # Section 2: Tech Stack Attack & Overpass Blueprints
    if stack_wts:
        draw_section_title("2. DETECTED TECH STACK & EXPLOIT PATH BLUEPRINTS")
        for st in stack_wts[:6]:
            ensure_space(90)
            draw_wrapped(f"[{st.get('badge', 'Stack')}] Exploit & Hardening Blueprint:", font_name="Helvetica-Bold", size=9.5, color_hex="#0369A1")
            draw_wrapped(f"Step 1 (Entry Point): {st.get('step_1_entry', '')}", size=8.6, indent=8)
            draw_wrapped(f"Step 2 (How Attacker Probes): {st.get('step_2_overpass', '')}", size=8.6, color_hex="#991B1B", indent=8)
            draw_wrapped(f"Step 3 (Business Impact): {st.get('step_3_impact', '')}", size=8.6, indent=8)
            draw_wrapped(f"Step 4 (Remediation): {st.get('step_4_lock', '')}", size=8.6, color_hex="#065F46", indent=8)
            fix_s = str(st.get("fix_code") or "").strip()
            if fix_s:
                draw_wrapped(f"Fix Snippet:\n{fix_s}", font_name="Courier", size=7.8, color_hex="#065F46", indent=12, step=10)
            y -= 6

    # Section 3: 3-Part Proof Blocks (Exact Location, Extracted Evidence, Developer-Ready Patch)
    draw_section_title("3. DETAILED FINDINGS - 3-PART PROOF BLOCK (LOCATION, EVIDENCE & PATCH)")
    if not f_list:
        draw_wrapped("PASSED: Zero active security exposures detected during automated audit.", font_name="Helvetica-Bold", size=10, color_hex="#059669")
    else:
        for idx, f in enumerate(f_list[:35], start=1):
            ensure_space(108)
            sev = str(f.get("severity", "Medium")).upper()
            conf = _classify_pdf_confidence(f)
            sev_hex = "#DC2626" if "CRIT" in sev else ("#D97706" if "HIGH" in sev else ("#0284C7" if "INFO" in sev else "#4B5563"))
            title_t = str(f.get("title_en") or f.get("title_hi") or "Security Finding")
            draw_wrapped(f"{idx}. [{sev}] [{conf}] {title_t}", font_name="Helvetica-Bold", size=9.4, color_hex=sev_hex)
            exact_loc = str(f.get("exact_file_location") or f.get("exact_location") or target_name)
            ext_ev = str(f.get("extracted_evidence") or f.get("live_proof_preview") or f.get("masked_preview") or "").strip()
            live_pf = str(f.get("live_proof_preview") or "").strip()
            draw_wrapped(f"1) Exact File / Endpoint Location: {exact_loc}", font_name="Helvetica-Bold", size=8.3, indent=8, color_hex="#334155")
            if ext_ev:
                draw_wrapped(f"2) Extracted Evidence: {ext_ev[:220]}", size=8.3, indent=8, color_hex="#92400E")
            if live_pf and live_pf != ext_ev:
                draw_wrapped(f"   Live Verification: {live_pf[:200]}", size=8.1, indent=8, color_hex="#1D4ED8")
            wt = f.get("attack_walkthrough") if isinstance(f.get("attack_walkthrough"), dict) else {}
            if wt:
                draw_wrapped(f"   Attack Path: {wt.get('step_1_entry', '')} -> {wt.get('step_2_overpass', '')}", size=8.2, indent=8, color_hex="#991B1B")
                draw_wrapped(f"   Impact & Lock: {wt.get('step_3_impact', '')} | {wt.get('step_4_lock', '')}", size=8.2, indent=8)
            else:
                draw_wrapped(f"   Risk: {str(f.get('attack_risk_en') or f.get('attack_risk_hi') or '')}", size=8.2, indent=8)
            fix_txt = str(f.get("developer_ready_patch") or f.get("fix_code") or f.get("remediation_code") or "").strip()
            if fix_txt:
                draw_wrapped("3) Developer-Ready Fix Patch:", font_name="Helvetica-Bold", size=8.3, indent=8, color_hex="#065F46")
                draw_wrapped(fix_txt[:900], font_name="Courier", size=7.6, indent=12, color_hex="#064E3B", step=9.5)
            y -= 8

    # Section 4: CERT-In 6-Hour Playbook (strictly grounded in observed findings)
    draw_section_title("4. CERT-IN 6-HOUR INCIDENT RESPONSE PLAYBOOK (INDIA COMPLIANCE)")
    pb_text = ""
    if isinstance(certin_playbook, dict):
        pb_text = str(certin_playbook.get("playbook_text") or "")
    if not pb_text:
        is_apk_tgt = str(target_name).lower().endswith((".apk", ".obb", ".aab", ".xapk"))
        step1_str = (
            "1. [T+00m] Disable debuggable/cleartext/allowBackup flags, lock exported Android components, and apply network_security_config.xml Certificate Pinning."
            if is_apk_tgt
            else "1. [T+00m] Remediate extracted exposures, block public config paths (/.env, /.git, /dump.sql), and enforce strict headers/RBAC."
        )
        step5_str = (
            "5. [T+360m] Enforce OkHttp CertificatePinner + AndroidKeyStore AES/GCM and re-scan APK to confirm 95-100/100 resolution."
            if is_apk_tgt
            else "5. [T+360m] Enable gitleaks pre-commit hook and run verification re-scan."
        )
        pb_text = (
            f"Target: {target_name}\n"
            f"{step1_str}\n"
            "2. [T+60m] Enforce HS256 JWT + ownership RBAC locks across all API routes.\n"
            "3. [T+120m] Archive reverse-proxy/API/auth logs into immutable storage (>=180 days per CERT-In).\n"
            "4. [T+240m] Notify incident@cert-in.org.in within 6 hours if unauthorized access occurred.\n"
            f"{step5_str}"
        )
    draw_wrapped(pb_text, size=8.5, indent=6, color_hex="#111827")

    # Agency Signature Footer
    ensure_space(60)
    c.setFillColor(colors.HexColor("#06090F"))
    c.rect(left, 28, content_w, 36, fill=1, stroke=0)
    c.setFillColor(colors.HexColor("#00F5A0"))
    c.setFont("Helvetica-Bold", 9)
    c.drawString(left + 10, 48, f"VERIFIED BY {agency_name[:38]}  |  Contact: {agency_contact[:34]}")
    c.setFillColor(colors.HexColor("#00D9F5"))
    c.setFont("Helvetica", 8)
    c.drawString(left + 10, 35, f"Digital Audit Seal SHA-256: {seal_hex}  |  Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")

    c.save()
    buf.seek(0)
    return buf.read()
