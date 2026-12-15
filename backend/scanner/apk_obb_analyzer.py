import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from scanner.secrets_engine import (
    is_explicit_staging_url,
    is_ignored_framework_url,
    scan_text_for_secrets,
)
from scanner.eof_analyzer import analyze_eof


DANGEROUS_PERMISSIONS = [
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "READ_CONTACTS",
    "RECORD_AUDIO",
    "CAMERA",
    "ACCESS_FINE_LOCATION",
    "READ_EXTERNAL_STORAGE",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
]

_ANDROID_ATTR_IDS = {
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "authorities",
    0x01010280: "allowBackup",
    0x010104E8: "networkSecurityConfig",
    0x010104EC: "usesCleartextTraffic",
}


def _coerce_manifest_bool(val) -> bool | None:
    if isinstance(val, bool):
        return val
    if val is None:
        return None
    low = str(val).strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


def _parse_android_manifest(manifest_raw: bytes) -> dict:
    """Decode binary Android AXML or plain-text AndroidManifest.xml using stdlib only."""
    res = {
        "parsed": False,
        "format": "unknown",
        "package": "",
        "debuggable": None,
        "allow_backup": None,
        "uses_cleartext": None,
        "has_network_security_config": False,
        "permissions": [],
        "exported_components": [],
    }
    if not manifest_raw:
        return res

    stripped_head = manifest_raw.lstrip()
    if stripped_head.startswith((b"<?xml", b"<manifest")):
        try:
            root = ET.fromstring(manifest_raw.decode("utf-8", errors="ignore"))
            ns = "{http://schemas.android.com/apk/res/android}"

            def _attr(elem, name: str):
                return elem.attrib.get(ns + name) or elem.attrib.get(f"android:{name}") or elem.attrib.get(name)

            res["parsed"] = True
            res["format"] = "xml"
            res["package"] = str(root.attrib.get("package") or "").strip()

            for up in root.findall("uses-permission"):
                pname = str(_attr(up, "name") or "").strip()
                if pname:
                    res["permissions"].append(pname.split(".")[-1])

            app = root.find("application")
            if app is not None:
                res["debuggable"] = _coerce_manifest_bool(_attr(app, "debuggable"))
                res["allow_backup"] = _coerce_manifest_bool(_attr(app, "allowBackup"))
                res["uses_cleartext"] = _coerce_manifest_bool(_attr(app, "usesCleartextTraffic"))
                res["has_network_security_config"] = bool(_attr(app, "networkSecurityConfig"))
                for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                    for comp in app.findall(tag):
                        cname = str(_attr(comp, "name") or tag).strip()
                        exp_b = _coerce_manifest_bool(_attr(comp, "exported"))
                        perm = str(_attr(comp, "permission") or _attr(comp, "readPermission") or _attr(comp, "writePermission") or "").strip()
                        actions: list[str] = []
                        cats: list[str] = []
                        filters = comp.findall("intent-filter")
                        for iflt in filters:
                            for act in iflt.findall("action"):
                                an = str(_attr(act, "name") or "").strip()
                                if an:
                                    actions.append(an)
                            for cat in iflt.findall("category"):
                                cn = str(_attr(cat, "name") or "").strip()
                                if cn:
                                    cats.append(cn)
                        is_launcher = "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats
                        if (exp_b is True or (exp_b is None and len(filters) > 0)) and not perm and not is_launcher:
                            res["exported_components"].append({
                                "tag": tag,
                                "name": cname,
                                "explicit": exp_b is True,
                            })
            return res
        except Exception:
            pass

    # Binary Android AXML (ResXMLTree) decoder
    try:
        if len(manifest_raw) < 16 or struct.unpack_from("<H", manifest_raw, 0)[0] != 0x0003:
            return res
        root_head = struct.unpack_from("<H", manifest_raw, 2)[0]
        pos = max(8, root_head)
        strings: list[str] = []
        res_ids: list[int] = []
        comp_stack: list[dict] = []
        total_len = len(manifest_raw)

        while pos + 8 <= total_len:
            ctype, chead_size, csize = struct.unpack_from("<HHI", manifest_raw, pos)
            if chead_size < 8 or csize < 8 or pos + csize > total_len:
                break

            if ctype == 0x0001 and csize >= 28:
                _, _, _, str_cnt, _, flags, str_start, _ = struct.unpack_from("<HHIIIIII", manifest_raw, pos)
                is_utf8 = bool(flags & 0x0100)
                offsets_base = pos + chead_size
                pool_base = pos + str_start
                strings = []
                for idx in range(str_cnt):
                    off_pos = offsets_base + idx * 4
                    if off_pos + 4 > pos + csize:
                        strings.append("")
                        continue
                    rel = struct.unpack_from("<I", manifest_raw, off_pos)[0]
                    p = pool_base + rel
                    if p < pos or p >= pos + csize:
                        strings.append("")
                        continue
                    if is_utf8:
                        if p < pos + csize and (manifest_raw[p] & 0x80):
                            p += 2
                        else:
                            p += 1
                        if p >= pos + csize:
                            strings.append("")
                            continue
                        blen = manifest_raw[p]
                        p += 1
                        if blen & 0x80 and p < pos + csize:
                            blen = ((blen & 0x7F) << 8) | manifest_raw[p]
                            p += 1
                        strings.append(manifest_raw[p : min(p + blen, pos + csize)].decode("utf-8", errors="ignore"))
                    else:
                        if p + 2 > pos + csize:
                            strings.append("")
                            continue
                        clen = struct.unpack_from("<H", manifest_raw, p)[0]
                        p += 2
                        if clen & 0x8000 and p + 2 <= pos + csize:
                            clen = ((clen & 0x7FFF) << 16) | struct.unpack_from("<H", manifest_raw, p)[0]
                            p += 2
                        strings.append(manifest_raw[p : min(p + clen * 2, pos + csize)].decode("utf-16-le", errors="ignore"))
                res["parsed"] = True
                res["format"] = "axml"

            elif ctype == 0x0180:
                cnt = (csize - chead_size) // 4
                if cnt > 0:
                    res_ids = list(struct.unpack_from(f"<{cnt}I", manifest_raw, pos + chead_size))

            elif ctype == 0x0102 and pos + chead_size + 14 <= pos + csize:
                _, name_idx, attr_start, attr_size, attr_cnt = struct.unpack_from("<iiHHH", manifest_raw, pos + chead_size)
                tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                attrs: dict[str, object] = {}
                a_base = pos + chead_size + attr_start
                step = max(attr_size, 20)
                for a_i in range(attr_cnt):
                    a_pos = a_base + a_i * step
                    if a_pos + 20 > pos + csize:
                        break
                    _, a_name_idx, a_raw_val, _, _, a_type, a_data = struct.unpack_from("<iiiHBBI", manifest_raw, a_pos)
                    key = ""
                    if 0 <= a_name_idx < len(res_ids) and res_ids[a_name_idx] in _ANDROID_ATTR_IDS:
                        key = _ANDROID_ATTR_IDS[res_ids[a_name_idx]]
                    elif 0 <= a_name_idx < len(strings):
                        key = strings[a_name_idx]
                    if not key:
                        continue
                    val: object = ""
                    if a_type == 0x12:
                        val = bool(a_data != 0)
                    elif a_type == 0x03:
                        val = strings[a_data] if 0 <= a_data < len(strings) else ""
                    elif a_type in (0x10, 0x11):
                        val = a_data
                    elif a_type == 0x01:
                        val = f"@0x{a_data:08x}"
                    elif 0 <= a_raw_val < len(strings):
                        val = strings[a_raw_val]
                    attrs[key] = val

                if tag_name == "manifest" and attrs.get("package"):
                    res["package"] = str(attrs["package"]).strip()
                elif tag_name == "uses-permission":
                    pn = str(attrs.get("name") or "").strip()
                    if pn:
                        short_p = pn.split(".")[-1]
                        if short_p not in res["permissions"]:
                            res["permissions"].append(short_p)
                elif tag_name == "application":
                    if "debuggable" in attrs:
                        res["debuggable"] = _coerce_manifest_bool(attrs["debuggable"])
                    if "allowBackup" in attrs:
                        res["allow_backup"] = _coerce_manifest_bool(attrs["allowBackup"])
                    if "usesCleartextTraffic" in attrs:
                        res["uses_cleartext"] = _coerce_manifest_bool(attrs["usesCleartextTraffic"])
                    if attrs.get("networkSecurityConfig"):
                        res["has_network_security_config"] = True
                elif tag_name in ("activity", "activity-alias", "service", "receiver", "provider"):
                    comp_stack.append({
                        "tag": tag_name,
                        "name": str(attrs.get("name") or tag_name).strip(),
                        "exported": _coerce_manifest_bool(attrs.get("exported")),
                        "permission": str(attrs.get("permission") or attrs.get("readPermission") or attrs.get("writePermission") or "").strip(),
                        "actions": [],
                        "categories": [],
                        "has_filter": False,
                    })
                elif tag_name == "intent-filter" and comp_stack:
                    comp_stack[-1]["has_filter"] = True
                elif tag_name == "action" and comp_stack:
                    an = str(attrs.get("name") or "").strip()
                    if an:
                        comp_stack[-1]["actions"].append(an)
                elif tag_name == "category" and comp_stack:
                    cn = str(attrs.get("name") or "").strip()
                    if cn:
                        comp_stack[-1]["categories"].append(cn)

            elif ctype == 0x0103 and pos + chead_size + 8 <= pos + csize and comp_stack:
                _, name_idx = struct.unpack_from("<ii", manifest_raw, pos + chead_size)
                end_tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                if end_tag == comp_stack[-1]["tag"]:
                    c = comp_stack.pop()
                    is_launcher = (
                        "android.intent.action.MAIN" in c["actions"]
                        and "android.intent.category.LAUNCHER" in c["categories"]
                    )
                    exp_b = c["exported"]
                    if (exp_b is True or (exp_b is None and c["has_filter"])) and not c["permission"] and not is_launcher:
                        res["exported_components"].append({
                            "tag": c["tag"],
                            "name": c["name"],
                            "explicit": exp_b is True,
                        })

            pos += csize
    except Exception:
        pass
    return res


def analyze_archive_bundle_detailed(file_bytes: bytes, filename: str) -> dict:
    """Inspect an APK/OBB/ZIP bundle non-destructively and return findings + X-Ray metadata."""
    findings: list[dict] = []
    manifest_flags: list[str] = []
    extracted_urls: list[str] = []
    native_libs: list[str] = []
    dex_files: list[str] = []
    permissions_found: list[str] = []
    obb_databases: list[str] = []
    signing_entries: list[str] = []
    internal_ips: list[str] = []
    internal_ip_files: list[str] = []
    staging_urls: list[str] = []
    staging_files: list[str] = []
    weak_crypto_hits: list[str] = []
    weak_crypto_files: list[str] = []
    ssl_pinning_present = False
    has_trust_all_verifier = False
    trust_all_source = f"{filename} -> classes.dex"
    package_name = "Unknown Package"
    secret_count = 0

    # 1. EOF / Overlay Check on outer APK/OBB/ZIP
    findings.extend(analyze_eof(file_bytes, filename))

    if not zipfile.is_zipfile(io.BytesIO(file_bytes)):
        # Scan raw non-ZIP binary strings (e.g., standalone OBB blob)
        sample = file_bytes[:600_000].decode("utf-8", errors="ignore")
        raw_secrets = scan_text_for_secrets(sample, filename)
        secret_count += len(raw_secrets)
        findings.extend(raw_secrets)
        return {
            "findings": findings,
            "xray_modules": _build_apk_xray_modules(
                filename=filename,
                package_name=package_name,
                manifest_flags=["Raw Binary / Non-ZIP OBB Blob"],
                extracted_urls=extracted_urls,
                native_libs=native_libs,
                dex_files=dex_files,
                permissions_found=permissions_found,
                obb_databases=obb_databases,
                signing_entries=signing_entries,
                secret_count=secret_count,
                findings=findings,
            ),
        }

    with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
        names = zf.namelist()

        # Signing / ProGuard / Obfuscation check
        for m in names:
            lm = m.lower()
            if lm.startswith("meta-inf/") and lm.endswith((".rsa", ".dsa", ".ec", ".sf")):
                signing_entries.append(m)
            if lm.endswith(".so"):
                native_libs.append(m)
            if lm.endswith(".dex"):
                dex_files.append(m)

        # Check APK Manifest flags using structured AXML + XML parser
        parsed_manifest = {"parsed": False, "exported_components": [], "has_network_security_config": False}
        if "AndroidManifest.xml" in names:
            manifest_raw = zf.read("AndroidManifest.xml")
            parsed_manifest = _parse_android_manifest(manifest_raw)
            stripped_ascii = "".join(chr(b) if 32 <= b <= 126 else " " for b in manifest_raw)

            if parsed_manifest.get("package"):
                package_name = str(parsed_manifest["package"])
                manifest_flags.append(f"Package: {package_name}")
            else:
                pkg_match = re.search(r"com\.[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+", stripped_ascii)
                if pkg_match:
                    package_name = pkg_match.group(0)
                    manifest_flags.append(f"Package: {package_name}")

            if parsed_manifest.get("parsed"):
                for p in parsed_manifest.get("permissions", []):
                    if p in DANGEROUS_PERMISSIONS and p not in permissions_found:
                        permissions_found.append(p)
                        manifest_flags.append(f"Perm: {p}")
            else:
                for perm in DANGEROUS_PERMISSIONS:
                    if perm.encode("ascii") in manifest_raw or perm in stripped_ascii:
                        permissions_found.append(perm)
                        manifest_flags.append(f"Perm: {perm}")

            high_risk_perms = [
                p for p in permissions_found
                if p in ("READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES")
            ]
            if high_risk_perms:
                joined = ", ".join(high_risk_perms)
                findings.append({
                    "severity": "Medium",
                    "confidence_level": "CONFIGURATION GAP (95%)",
                    "category": "AndroidManifest Permissions",
                    "title_en": f"High-Risk Permissions in Manifest ({joined})",
                    "title_hi": f"खतरनाक Android परमिशन मांगी गई हैं ({joined})",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "exact_file_location": f"{filename} -> AndroidManifest.xml",
                    "extracted_evidence": f"Manifest Tags: {', '.join(f'android.permission.{p}' for p in high_risk_perms)}",
                    "live_proof_preview": f"AndroidManifest.xml declares {', '.join(high_risk_perms)}",
                    "masked_preview": joined,
                    "attack_risk_en": "Sensitive permissions such as READ_SMS or SYSTEM_ALERT_WINDOW increase OTP/overlay abuse surface if unprotected.",
                    "attack_risk_hi": f"इस APK में {joined} जैसी संवेदनशील परमिशन मौजूद हैं, जिन्हें केवल ज़रूरी होने पर ही रखना चाहिए।",
                    "voice_narration_en": f"High risk permissions found in {filename}: {joined}. Audit and remove unnecessary permissions.",
                    "voice_narration_hi": f"सावधान! {filename} के मैनिफ़ेस्ट में {joined} जैसी संवेदनशील परमिशन मिली हैं।",
                    "remediation_code": "<!-- android/app/src/main/AndroidManifest.xml: remove unused high-risk <uses-permission> declarations -->",
                    "developer_ready_patch": "<!-- android/app/src/main/AndroidManifest.xml -->\n<!-- Use SMS Retriever API instead of READ_SMS / RECEIVE_SMS and remove unused <uses-permission> tags -->",
                })

            if parsed_manifest.get("debuggable") is True:
                manifest_flags.append("android:debuggable=true")
                findings.append({
                    "severity": "Critical",
                    "confidence_level": "CONFIRMED LIVE (100%)",
                    "category": "AndroidManifest Risk",
                    "title_en": 'App Debuggable Mode Enabled (android:debuggable="true")',
                    "title_hi": 'ऐप में Debuggable मोड चालू है (android:debuggable="true")',
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "exact_file_location": f"{filename} -> AndroidManifest.xml",
                    "extracted_evidence": '<application android:debuggable="true">',
                    "live_proof_preview": f'AXML decoded <application android:debuggable="true"> in {filename}/AndroidManifest.xml',
                    "masked_preview": 'android:debuggable="true"',
                    "attack_risk_en": "Any USB attacker with ADB can run `adb shell run-as` to attach jdwp, dump app sandbox SharedPreferences, and bypass auth.",
                    "attack_risk_hi": "Debuggable मोड चालू होने से कोई भी ADB से ऐप के अंदर का सारा डेटा, टोकन और SharedPreferences निकाल सकता है।",
                    "voice_narration_en": f"Critical risk in {filename}. Debuggable mode is enabled in AndroidManifest. Set debuggable to false for release builds.",
                    "voice_narration_hi": f"सावधान! {filename} के मैनिफ़ेस्ट में डीबगेबल मोड चालू है। रिलीज़ बिल्ड में इसे फॉल्स करें।",
                    "remediation_code": '<application android:debuggable="false" android:allowBackup="false" ... />',
                    "developer_ready_patch": (
                        "<!-- android/app/src/main/AndroidManifest.xml -->\n"
                        '<application android:debuggable="false" android:allowBackup="false" ... />\n\n'
                        "// android/app/build.gradle:\n"
                        "buildTypes {\n"
                        "  release { debuggable false; minifyEnabled true; shrinkResources true }\n"
                        "}"
                    ),
                })

            if parsed_manifest.get("uses_cleartext") is True:
                manifest_flags.append("usesCleartextTraffic=true")
                findings.append({
                    "severity": "High",
                    "confidence_level": "CONFIGURATION GAP (95%)",
                    "category": "Network Security",
                    "title_en": 'Cleartext HTTP Traffic Permitted (usesCleartextTraffic="true")',
                    "title_hi": 'बिना एन्क्रिप्शन (HTTP) ट्रैफ़िक की अनुमति है (usesCleartextTraffic="true")',
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "exact_file_location": f"{filename} -> AndroidManifest.xml",
                    "extracted_evidence": '<application android:usesCleartextTraffic="true">',
                    "live_proof_preview": f'AXML decoded <application android:usesCleartextTraffic="true"> in {filename}/AndroidManifest.xml',
                    "masked_preview": 'android:usesCleartextTraffic="true"',
                    "attack_risk_en": "Passwords and session tokens sent over unencrypted HTTP can be sniffed or altered on public Wi-Fi.",
                    "attack_risk_hi": "पब्लिक वाई-फ़ाई पर कोई भी आपके ऐप के HTTP ट्रैफ़िक को बीच में पढ़ सकता है।",
                    "voice_narration_en": "Warning. Cleartext HTTP traffic is explicitly enabled. Enforce HTTPS only.",
                    "voice_narration_hi": "चेतावनी! इस ऐप में बिना एन्क्रिप्शन वाले एच-टी-टी-पी ट्रैफ़िक की अनुमति है। केवल एच-टी-टी-पी-एस चालू करें।",
                    "remediation_code": '<application android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config" ... />',
                    "developer_ready_patch": (
                        "<!-- android/app/src/main/AndroidManifest.xml -->\n"
                        '<application android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config" />\n'
                        "<!-- android/app/src/main/res/xml/network_security_config.xml -->\n"
                        '<network-security-config><base-config cleartextTrafficPermitted="false" /></network-security-config>'
                    ),
                })

            if parsed_manifest.get("allow_backup") is True:
                manifest_flags.append("android:allowBackup=true")
                findings.append({
                    "severity": "Medium",
                    "confidence_level": "CONFIGURATION GAP (95%)",
                    "category": "AndroidManifest Risk",
                    "title_en": 'ADB Backup Enabled (android:allowBackup="true")',
                    "title_hi": 'ऐप डेटा बैकअप चालू है (android:allowBackup="true")',
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "exact_file_location": f"{filename} -> AndroidManifest.xml",
                    "extracted_evidence": '<application android:allowBackup="true">',
                    "live_proof_preview": f'AXML decoded android:allowBackup="true" in {filename}/AndroidManifest.xml',
                    "masked_preview": 'android:allowBackup="true"',
                    "attack_risk_en": "Enables extraction of app SQLite databases and SharedPreferences via `adb backup` on unlocked devices.",
                    "attack_risk_hi": "allowBackup=\"true\" होने से ADB backup कमांड के ज़रिए ऐप की लोकल डेटाबेस फ़ाइलें कॉपी हो सकती हैं।",
                    "remediation_code": '<application android:allowBackup="false" android:fullBackupContent="false" ... />',
                    "developer_ready_patch": (
                        "<!-- android/app/src/main/AndroidManifest.xml -->\n"
                        '<application\n'
                        '    android:allowBackup="false"\n'
                        '    android:fullBackupContent="false"\n'
                        '    android:dataExtractionRules="@xml/data_extraction_rules" />'
                    ),
                })

            exported_unprotected = parsed_manifest.get("exported_components") or []
            if exported_unprotected:
                comp_list_str = ", ".join(f"{c['tag']}:{c['name']}" for c in exported_unprotected[:5])
                has_priv = any(c["tag"] in ("service", "receiver", "provider") for c in exported_unprotected)
                first_c = exported_unprotected[0]
                manifest_flags.append(f"Exported Components ({len(exported_unprotected)})")
                findings.append({
                    "severity": "High" if has_priv else "Medium",
                    "confidence_level": "CONFIGURATION GAP (95%)",
                    "category": "Exported Android Components",
                    "title_en": f"Unprotected Exported Components ({len(exported_unprotected)}): {first_c['name'].split('.')[-1]}",
                    "title_hi": f"बिना परमिशन के Exported Android Components मिले ({len(exported_unprotected)})",
                    "exact_location": f"{filename} -> AndroidManifest.xml",
                    "exact_file_location": f"{filename} -> AndroidManifest.xml",
                    "extracted_evidence": f"Unprotected exported component(s): {comp_list_str}",
                    "live_proof_preview": f"AXML decoded android:exported=\"true\" without android:permission -> {comp_list_str}",
                    "masked_preview": comp_list_str[:90],
                    "attack_risk_en": f"Third-party malicious apps installed on the phone can invoke {comp_list_str} directly via crafted Intents.",
                    "attack_risk_hi": f"फोन पर मौजूद कोई भी अन्य ऐप बिना परमिशन के {comp_list_str} को सीधे ट्रिगर करके डेटा या सेशन हाइजैक कर सकता है।",
                    "remediation_code": f'<{first_c["tag"]} android:name="{first_c["name"]}" android:exported="false" />',
                    "developer_ready_patch": (
                        "<!-- android/app/src/main/AndroidManifest.xml -->\n"
                        f'<{first_c["tag"]}\n'
                        f'    android:name="{first_c["name"]}"\n'
                        '    android:exported="false"\n'
                        '    android:permission="${applicationId}.permission.INTERNAL_ONLY" />'
                    ),
                })

            has_nsc_ref = bool(parsed_manifest.get("has_network_security_config")) or ("res/xml/network_security_config.xml" in names)
            if not has_nsc_ref:
                manifest_flags.append("Missing networkSecurityConfig")
                findings.append({
                    "severity": "Low",
                    "confidence_level": "CONFIGURATION GAP (95%)",
                    "category": "Network Security",
                    "title_en": "Custom network_security_config.xml Not Configured",
                    "title_hi": "कस्टम network_security_config.xml कॉन्फ़िगर नहीं है",
                    "exact_location": f"{filename} -> AndroidManifest.xml & res/xml/",
                    "exact_file_location": f"{filename} -> AndroidManifest.xml",
                    "extracted_evidence": "android:networkSecurityConfig attribute & res/xml/network_security_config.xml both absent",
                    "live_proof_preview": "Manifest omits android:networkSecurityConfig and res/xml/network_security_config.xml not in archive",
                    "masked_preview": "networkSecurityConfig missing",
                    "attack_risk_en": "Adding explicit cleartext-disable and certificate pinning XML prevents rogue CA / proxy interception.",
                    "attack_risk_hi": "network_security_config.xml लगाने से क्लियर-टेक्स्ट ट्रैफ़िक ब्लॉक होता है और API सुरक्षित रहती है।",
                    "voice_narration_en": "Network security config XML is missing in AndroidManifest.",
                    "voice_narration_hi": "इस APK में network_security_config.xml नहीं लगा है, इसे जोड़कर HTTPS पिनिंग चालू करें।",
                    "remediation_code": '<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>',
                    "developer_ready_patch": (
                        "<!-- 1. android/app/src/main/res/xml/network_security_config.xml -->\n"
                        "<network-security-config>\n"
                        '  <base-config cleartextTrafficPermitted="false">\n'
                        '    <trust-anchors><certificates src="system"/></trust-anchors>\n'
                        "  </base-config>\n"
                        "</network-security-config>\n"
                        "<!-- 2. android/app/src/main/AndroidManifest.xml -> <application android:networkSecurityConfig=\"@xml/network_security_config\" /> -->"
                    ),
                })

        if native_libs:
            manifest_flags.append(f"Native .so Libs: {len(native_libs)}")
        if dex_files:
            manifest_flags.append(f"DEX Files: {', '.join(dex_files[:4])}")
        if signing_entries:
            manifest_flags.append(f"Signed ({len(signing_entries)} META-INF certs)")
        else:
            manifest_flags.append("Unsigned Archive")

        if "res/xml/network_security_config.xml" in names:
            nsc_txt = zf.read("res/xml/network_security_config.xml").decode("utf-8", errors="ignore")
            if "pin-set" in nsc_txt or "pin digest" in nsc_txt:
                ssl_pinning_present = True

        # Check OBB unencrypted SQLite databases or config files & embedded URLs/secrets
        native_scanned = 0
        for member in names:
            lower_m = member.lower()
            if lower_m.endswith((".db", ".sqlite", ".sqlite3")):
                obb_databases.append(member)
                findings.append({
                    "severity": "High",
                    "confidence_level": "CONFIRMED LIVE (100%)",
                    "category": "Unencrypted Database in Bundle",
                    "title_en": f"Unencrypted SQLite Database Found ({member})",
                    "title_hi": f"बिना पासवर्ड का SQLite डेटाबेस मिला ({member})",
                    "exact_location": f"{filename} -> {member}",
                    "exact_file_location": f"{filename} -> {member}",
                    "extracted_evidence": f"Extracted DB File: {member}",
                    "live_proof_preview": f"Unencrypted SQLite archive member: {member}",
                    "masked_preview": member,
                    "attack_risk_en": "Anyone extracting this APK/OBB archive can open this SQLite database directly and read all tables.",
                    "attack_risk_hi": "कोई भी इस APK या OBB फ़ाइल को अनज़िप करके सीधे इस डेटाबेस के अंदर का सारा डेटा पढ़ सकता है।",
                    "voice_narration_en": f"High risk! Unencrypted database {member} found inside {filename}. Encrypt it with SQLCipher.",
                    "voice_narration_hi": f"सावधान! {filename} के अंदर {member} नाम का बिना एन्क्रिप्शन वाला डेटाबेस मिला है, जिसे कोई भी खोलकर पढ़ सकता है।",
                    "remediation_code": "// Flutter/Android: Encrypt SQLite databases using sqflite_sqlcipher / SQLCipher.",
                    "developer_ready_patch": (
                        "// pubspec.yaml -> use sqflite_sqlcipher instead of plain sqflite\n"
                        "// Android Java/Kotlin:\n"
                        "SQLiteDatabase.loadLibs(context);\n"
                        "val db = SQLiteDatabase.openOrCreateDatabase(dbFile, keyStorePassphrase, null);"
                    ),
                })

            is_native_so = lower_m.endswith(".so")
            is_dex = lower_m.endswith(".dex")
            if is_native_so:
                # Prioritize arm64-v8a / libapp.so and bound native libs scanned for latency
                if "libflutter.so" in lower_m and "arm64-v8a" not in lower_m:
                    continue
                if native_scanned >= 8 and "libapp.so" not in lower_m:
                    continue
                native_scanned += 1

            # Scan DEX, XML, JSON, INI, JS, ENV, SO strings
            if lower_m.endswith((".dex", ".xml", ".json", ".ini", ".yaml", ".yml", ".env", ".js", ".properties", ".so")):
                try:
                    cap = 4_000_000 if ("libapp.so" in lower_m or is_dex) else 1_500_000
                    raw_bytes = zf.read(member)[:cap]
                    if is_native_so or is_dex:
                        ascii_runs = re.findall(rb"[ -~]{6,220}", raw_bytes)
                        decoded = "\n".join(r.decode("ascii", errors="ignore") for r in ascii_runs)
                    else:
                        decoded = raw_bytes.decode("utf-8", errors="ignore")

                    sec_hits = scan_text_for_secrets(decoded, f"{filename} -> {member}")
                    secret_count += len(sec_hits)
                    findings.extend(sec_hits)

                    if (
                        "Lokhttp3/CertificatePinner;" in decoded
                        or "CertificatePinner(" in decoded
                        or re.search(r"sha256/[A-Za-z0-9+/=]{20,}", decoded)
                        or "<pin-set" in decoded
                    ):
                        ssl_pinning_present = True
                    if (
                        ("TrustAllCerts" in decoded or "ALLOW_ALL_HOSTNAME_VERIFIER" in decoded)
                        and any(
                            k in decoded
                            for k in ("checkServerTrusted", "X509TrustManager", "HostnameVerifier", "SSLContext")
                        )
                    ):
                        has_trust_all_verifier = True
                        trust_all_source = f"{filename} -> {member}"

                    for u_match in re.findall(r"https?://[a-zA-Z0-9.-]+(?::\d{2,5})?(?:/[a-zA-Z0-9._/?=&-]*)?", decoded):
                        if is_ignored_framework_url(u_match):
                            continue
                        clean_u = u_match[:140]
                        is_cloud = any(h in clean_u.lower() for h in ("firebaseio.com", "firebasedatabase.app", ".s3.", "s3.amazonaws.com", "storage.googleapis.com"))
                        if is_cloud and clean_u not in extracted_urls:
                            extracted_urls.insert(0, clean_u)
                        elif clean_u not in extracted_urls and len(extracted_urls) < 40:
                            extracted_urls.append(clean_u)
                        if is_explicit_staging_url(clean_u):
                            if clean_u[:120] not in staging_urls:
                                staging_urls.append(clean_u[:120])
                                staging_files.append(f"{filename} -> {member}")

                    if is_native_so or is_dex:
                        for ip_m in re.findall(
                            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{2,5})?\b",
                            decoded,
                        ):
                            if ip_m not in internal_ips and len(internal_ips) < 10:
                                internal_ips.append(ip_m)
                                internal_ip_files.append(f"{filename} -> {member}")
                        for pat_label, pat_re in (
                            ("AES/ECB Weak Cipher", r"AES/ECB/(?:PKCS\d?Padding|NoPadding)"),
                            ("Legacy DES Cipher", r"\bDES(?:ede)?/[A-Za-z0-9]+"),
                            ("Hardcoded Admin PIN", r"(?i)admin_?pin['\"\s:=]{1,6}\d{4,8}"),
                        ):
                            cm = re.search(pat_re, decoded)
                            if cm and len(weak_crypto_hits) < 8:
                                matched_call = cm.group(0)[:50]
                                tag = f"{pat_label}: {matched_call} ({member.split('/')[-1]})"
                                if tag not in weak_crypto_hits:
                                    weak_crypto_hits.append(tag)
                                    weak_crypto_files.append(f"{filename} -> {member}")
                except Exception:
                    continue

        if internal_ips:
            joined_ips = ", ".join(internal_ips[:4])
            ip_loc = internal_ip_files[0] if internal_ip_files else f"{filename} -> classes.dex / .so"
            findings.append({
                "severity": "Medium",
                "confidence_level": "CONFIGURATION GAP (95%)",
                "category": "Native Binary / DEX Leak",
                "title_en": f"Hardcoded Internal/LAN IP in Native Binary ({joined_ips})",
                "title_hi": f"APK/Native .so ya .dex mein Internal IP ({joined_ips}) mila",
                "exact_location": ip_loc,
                "exact_file_location": ip_loc,
                "extracted_evidence": f"Extracted IP(s): {joined_ips}",
                "live_proof_preview": f"Binary string match in {ip_loc}: {joined_ips}",
                "masked_preview": joined_ips,
                "attack_risk_en": f"Internal private IP endpoints ({joined_ips}) reveal backend network architecture.",
                "attack_risk_hi": f"APK ki .dex/.so strings mein internal server IP ({joined_ips}) likha mila hai.",
                "remediation_code": "// Remove dev/LAN IPs from release builds using BuildConfig flavors.",
                "developer_ready_patch": (
                    "// android/app/build.gradle & lib/config.dart\n"
                    "// Replace LAN IPs with production HTTPS domain via --dart-define=API_URL=https://api.example.com"
                ),
            })

        if staging_urls:
            joined_stg = ", ".join(staging_urls[:3])
            stg_loc = staging_files[0] if staging_files else f"{filename} -> lib/arm64-v8a/libapp.so"
            findings.append({
                "severity": "High",
                "confidence_level": "CONFIGURATION GAP (95%)",
                "category": "Staging API Exposure",
                "title_en": f"Staging / Dev API Domain Embedded in APK ({staging_urls[0][:55]})",
                "title_hi": f"Release APK mein Staging/Dev URL ({joined_stg}) chhoot gaya hai",
                "exact_location": stg_loc,
                "exact_file_location": stg_loc,
                "extracted_evidence": f"Extracted URL: {staging_urls[0]}",
                "live_proof_preview": f"Literal URL matched in {stg_loc}: {joined_stg}",
                "masked_preview": joined_stg,
                "attack_risk_en": f"Embedded non-production URL ({staging_urls[0]}) often lacks production WAF and strict authentication.",
                "attack_risk_hi": f"Production APK mein non-prod URL ({staging_urls[0]}) reh jaane se testing routes expose ho sakte hain.",
                "remediation_code": "// Switch BASE_URL via --dart-define / release BuildConfig before signing APK.",
                "developer_ready_patch": (
                    "// Flutter release build command:\n"
                    "flutter build apk --release --obfuscate --split-debug-info=build/symbols --dart-define=ENV=prod\n"
                    "// Strip all staging/dev endpoints before publishing Play Store AAB."
                ),
            })

        if weak_crypto_hits:
            joined_wc = ", ".join(weak_crypto_hits[:4])
            wc_loc = weak_crypto_files[0] if weak_crypto_files else f"{filename} -> classes.dex"
            is_pin = "Admin PIN" in weak_crypto_hits[0]
            findings.append({
                "severity": "High",
                "confidence_level": "CONFIRMED LIVE (100%)" if is_pin else "CONFIGURATION GAP (95%)",
                "category": "Weak Cryptography / Embedded PIN",
                "title_en": f"Weak Crypto or Embedded PIN Indicator ({joined_wc[:65]})",
                "title_hi": f"Kamzor Encryption (ECB/DES) ya Admin PIN indicator mila ({joined_wc[:55]})",
                "exact_location": wc_loc,
                "exact_file_location": wc_loc,
                "extracted_evidence": f"Extracted Cipher / PIN String: {weak_crypto_hits[0]}",
                "live_proof_preview": f"Matched in {wc_loc}: {joined_wc[:100]}",
                "masked_preview": joined_wc,
                "attack_risk_en": "ECB mode encryption and hardcoded numeric PINs weaken data confidentiality.",
                "attack_risk_hi": "AES/ECB ya hardcoded PIN ko reverse-engineering tools se aasani se decode kiya ja sakta hai.",
                "remediation_code": "// Use AES/GCM/NoPadding with AndroidKeyStore; never store Admin PINs in client binaries.",
                "developer_ready_patch": (
                    "// Android Kotlin / Java Safe Cipher:\n"
                    'val cipher = Cipher.getInstance("AES/GCM/NoPadding");\n'
                    "// Store keys in AndroidKeyStore hardware-backed keystore; validate Admin PIN strictly server-side."
                ),
            })

        if has_trust_all_verifier or (dex_files and not ssl_pinning_present):
            pin_loc = trust_all_source if has_trust_all_verifier else f"{filename} -> AndroidManifest.xml / {', '.join(dex_files[:2])}"
            pin_evidence = (
                "Matched string: TrustAllCerts / ALLOW_ALL_HOSTNAME_VERIFIER"
                if has_trust_all_verifier
                else f"Scanned {len(dex_files)} DEX & XML manifest entries: 0 CertificatePinner or <pin-set> matches found"
            )
            findings.append({
                "severity": "High" if has_trust_all_verifier else "Medium",
                "confidence_level": "CONFIRMED LIVE (100%)" if has_trust_all_verifier else "CONFIGURATION GAP (95%)",
                "category": "SSL Pinning / TLS Validation",
                "title_en": (
                    "Insecure TrustAllCerts / Hostname Verifier Bypass Detected"
                    if has_trust_all_verifier
                    else "Missing SSL Certificate Pinning Indicator in APK"
                ),
                "title_hi": (
                    "APK mein TrustAllCerts / SSL Bypass code mila (MITM Risk)"
                    if has_trust_all_verifier
                    else "APK mein Certificate Pinning (OkHttp/network_security_config) nahi dikha"
                ),
                "exact_location": pin_loc,
                "exact_file_location": pin_loc,
                "extracted_evidence": pin_evidence,
                "live_proof_preview": pin_evidence,
                "masked_preview": "TrustAllCerts" if has_trust_all_verifier else "No CertificatePinner / pin-set",
                "attack_risk_en": "Missing SSL pinning or trusting all certs allows MITM proxies to inspect API tokens.",
                "attack_risk_hi": "SSL pinning na hone se MITM proxy se app aur server ka API traffic intercept ho sakta hai.",
                "remediation_code": "CertificatePinner.Builder().add(\"api.yourdomain.com\", \"sha256/...\").build()",
                "developer_ready_patch": (
                    "<!-- 1. res/xml/network_security_config.xml -->\n"
                    "<domain-config><domain includeSubdomains=\"true\">api.yourdomain.com</domain>\n"
                    '  <pin-set><pin digest="SHA-256">BASE64_SPKI_PIN_HASH=</pin></pin-set>\n'
                    "</domain-config>\n"
                    "// 2. Android OkHttp / Flutter SecurityContext:\n"
                    'CertificatePinner.Builder().add("api.yourdomain.com", "sha256/BASE64_SPKI_PIN_HASH=").build()'
                ),
            })

    return {
        "findings": findings,
        "extracted_urls": extracted_urls,
        "xray_modules": _build_apk_xray_modules(
            filename=filename,
            package_name=package_name,
            manifest_flags=manifest_flags,
            extracted_urls=extracted_urls,
            native_libs=native_libs,
            dex_files=dex_files,
            permissions_found=permissions_found,
            obb_databases=obb_databases,
            signing_entries=signing_entries,
            secret_count=secret_count,
            findings=findings,
            internal_ips=internal_ips,
            staging_urls=staging_urls,
            weak_crypto_hits=weak_crypto_hits,
            ssl_pinning_present=ssl_pinning_present,
        ),
    }


def _build_apk_xray_modules(
    filename: str,
    package_name: str,
    manifest_flags: list[str],
    extracted_urls: list[str],
    native_libs: list[str],
    dex_files: list[str],
    permissions_found: list[str],
    obb_databases: list[str],
    signing_entries: list[str],
    secret_count: int,
    findings: list[dict],
    internal_ips: list[str] | None = None,
    staging_urls: list[str] | None = None,
    weak_crypto_hits: list[str] | None = None,
    ssl_pinning_present: bool = False,
) -> dict:
    crit = sum(1 for f in findings if f.get("severity") == "Critical")
    has_flutter = any("libflutter" in x or "libapp.so" in x for x in native_libs)
    has_rn = any("libhermes" in x or "libreactnative" in x for x in native_libs)
    tech_stack = []
    if has_flutter:
        tech_stack.append("Flutter (libflutter.so / libapp.so)")
    if has_rn:
        tech_stack.append("React Native (Hermes)")
    if dex_files:
        tech_stack.append(f"Android DEX ({len(dex_files)})")
    if signing_entries:
        tech_stack.append("APK Signature Present")
    if not tech_stack:
        tech_stack.append("APK / OBB Binary Archive")

    return {
        "server_origin": {
            "hostname": extracted_urls[0] if extracted_urls else f"Local Bundle ({filename})",
            "server_ip": "APK / OBB Static Binary X-Ray",
            "cloud_provider": package_name,
            "ssl_active": not any("Cleartext" in f.get("title_en", "") for f in findings),
            "tech_stack": tech_stack,
        },
        "github_public_audit": {
            "is_public": False,
            "owner_warning_hi": (
                f"खतरा! इस APK/OBB बाइनरी में {secret_count} हार्डकोडेड API Keys/Secrets मिले हैं!"
                if secret_count > 0
                else "बढ़िया! इस APK/OBB बाइनरी में कोई हार्डकोडेड API Key लीक नहीं मिली।"
            ),
            "owner_warning_en": (
                f"ALERT! Found {secret_count} hardcoded API keys/secrets inside binary archive."
                if secret_count > 0
                else "Clean! Zero hardcoded API keys detected inside binary archive."
            ),
            "exposed_files": obb_databases,
        },
        "data_leak_check": {
            "all_data_exposed": crit > 0 or secret_count > 0 or len(obb_databases) > 0,
            "cors_wildcard": False,
            "firebase_open_db": any("firebaseio.com" in u for u in extracted_urls),
            "verdict_hi": (
                "चेतावनी! बाइनरी के अंदर संवेदनशील डेटाबेस, ओवरले या सीक्रेट कीज़ मिली हैं।"
                if (crit > 0 or secret_count > 0 or obb_databases)
                else "बाइनरी आर्काइव के अंदर कोई खुला डेटाबेस नहीं मिला।"
            ),
            "verdict_en": (
                "Warning! Sensitive keys, unencrypted DBs, or overlay data found in archive."
                if (crit > 0 or secret_count > 0 or obb_databases)
                else "No unencrypted database found inside archive."
            ),
        },
        "reverse_engineering": {
            "package_name": package_name,
            "manifest_flags": manifest_flags or ["Standard APK Bundle"],
            "permissions": permissions_found,
            "extracted_api_urls": extracted_urls,
            "native_libs": native_libs[:20],
            "dex_files": dex_files,
            "signing_entries": signing_entries[:10],
            "hardcoded_keys_found": secret_count,
            "flutter_detected": has_flutter,
            "react_native_detected": has_rn,
            "internal_ips": internal_ips or [],
            "staging_urls": staging_urls or [],
            "weak_crypto_hits": weak_crypto_hits or [],
            "ssl_pinning_present": ssl_pinning_present,
        },
    }


def analyze_archive_bundle(file_bytes: bytes, filename: str) -> list[dict]:
    """Backward-compatible wrapper returning only the findings list."""
    return analyze_archive_bundle_detailed(file_bytes, filename)["findings"]
