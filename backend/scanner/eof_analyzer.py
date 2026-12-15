import hashlib
import math
import re
import struct

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    entropy = 0.0
    length = len(data)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)

def find_true_eof(data: bytes, filename: str) -> tuple[str, int]:
    lower = filename.lower()
    size = len(data)

    # PNG: IEND chunk (49 45 4E 44 AE 42 60 82)
    if data.startswith(b"\x89PNG\r\n\x1a\n") or lower.endswith(".png"):
        marker = b"IEND\xaeB`\x82"
        idx = data.rfind(marker)
        if idx != -1:
            return ("PNG", idx + len(marker))

    # JPEG: FF D9
    if data.startswith(b"\xff\xd8") or lower.endswith((".jpg", ".jpeg")):
        idx = data.rfind(b"\xff\xd9")
        if idx != -1:
            return ("JPEG", idx + 2)

    # PDF: %%EOF
    if data.startswith(b"%PDF") or lower.endswith(".pdf"):
        idx = data.rfind(b"%%EOF")
        if idx != -1:
            end = idx + 5
            while end < size and data[end:end+1] in (b"\r", b"\n"):
                end += 1
            return ("PDF", end)

    # ZIP / APK / XAPK / OBB: End of Central Directory (PK\x05\x06)
    if data.startswith(b"PK\x03\x04") or lower.endswith((".zip", ".apk", ".xapk", ".obb")):
        eocd_sig = b"PK\x05\x06"
        idx = data.rfind(eocd_sig)
        if idx != -1 and idx + 22 <= size:
            comment_len = struct.unpack("<H", data[idx+20:idx+22])[0]
            expected_end = idx + 22 + comment_len
            if expected_end <= size:
                return ("ZIP/APK/OBB", expected_end)

    return ("BINARY", size)

def analyze_eof(data: bytes, filename: str) -> list[dict]:
    findings = []
    fmt, eof_offset = find_true_eof(data, filename)
    total_size = len(data)
    trailing_bytes = total_size - eof_offset

    if trailing_bytes > 0:
        overlay = data[eof_offset:]
        entropy = shannon_entropy(overlay)
        ascii_strings = re.findall(rb"[ -~]{6,}", overlay)
        preview_strings = [s.decode("utf-8", errors="ignore") for s in ascii_strings[:5]]
        severity = "Critical" if (entropy > 7.2 or len(preview_strings) > 0) else "High"

        findings.append({
            "severity": severity,
            "category": "EOF / Overlay Anomaly",
            "title_en": f"Hidden Data Appended After {fmt} EOF ({trailing_bytes} bytes)",
            "title_hi": f"{fmt} के EOF (End-of-File) के बाद {trailing_bytes} बाइट्स का छुपा डेटा मिला",
            "exact_location": f"{filename} @ byte offset {eof_offset}..{total_size}",
            "masked_preview": ", ".join(preview_strings) if preview_strings else f"Binary/Encrypted Blob (Entropy: {entropy})",
            "attack_risk_en": f"Attackers or unauthorized repackagers append hidden payloads, backdoor configs, or leaked secrets after the valid {fmt} EOF marker.",
            "attack_risk_hi": f"इस फ़ाइल के असली अंत (EOF) के बाद एक्स्ट्रा डेटा जोड़ा गया है। यहाँ से कोई छिपे हुए पासवर्ड पढ़ सकता है या फ़ाइल में छेड़छाड़ (tampering) हो सकती है।",
            "voice_narration_en": f"Alert! In {filename}, {trailing_bytes} hidden bytes were found after the End of File marker at offset {eof_offset}. Strip trailing overlay data and re-sign the file.",
            "voice_narration_hi": f"सावधान! आपकी फ़ाइल {filename} के असली अंत यानी ई-ओ-एफ के बाद {trailing_bytes} बाइट्स का छुपा हुआ डेटा मिला है। यहाँ से संवेदनशील जानकारी लीक हो सकती है, तुरंत फ़ाइल को री-बिल्ड और साइन करें।",
            "remediation_code": f"# Strip post-EOF trailing bytes safely:\nhead -c {eof_offset} '{filename}' > 'clean_{filename}'"
        })
    return findings


def extract_file_metadata(data: bytes, filename: str) -> dict:
    """Return non-destructive binary container, EOF, entropy, and hash metadata."""
    fmt, eof_offset = find_true_eof(data, filename)
    total_size = len(data)
    trailing_bytes = max(0, total_size - eof_offset)
    overlay = data[eof_offset:] if trailing_bytes > 0 else b""
    ascii_strings = re.findall(rb"[ -~]{6,}", overlay)
    return {
        "filename": filename,
        "format": fmt,
        "total_bytes": total_size,
        "size_mb": round(total_size / (1024 * 1024), 3),
        "sha256": hashlib.sha256(data).hexdigest(),
        "overall_entropy": shannon_entropy(data[:200_000]),
        "true_eof_offset": eof_offset,
        "trailing_overlay_bytes": trailing_bytes,
        "overlay_entropy": shannon_entropy(overlay) if trailing_bytes > 0 else 0.0,
        "overlay_strings_preview": [s.decode("utf-8", errors="ignore") for s in ascii_strings[:8]],
        "eof_clean": trailing_bytes == 0,
    }
