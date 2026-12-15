# KavachScan-Pro-V2

**KavachScan Pro V2 (v7.0.0)** — Ultra-clean 2-button executive dark UI + autonomous token-hunter security engine (FastAPI + Flutter Client & Admin APKs).

## Highlights

- **Executive 2-Button UI**: `🚀 RUN COMPLETE 1-TAP AUDIT` and `📄 Download Complete Master PoC PDF` — every manual tool lives in a collapsed `⚙️ Advanced Manual Tools & Settings` drawer.
- **Token Hunter**: `📡 Live VPN Sniff` (local VPN + loopback HTTP proxy, no MITM on HTTPS), `🔑 APK Token Miner` (JWT / Bearer / secret / HMAC-salt miner with masked records), and `📋 Paste cURL / HTTP` (cURL, raw HTTP, HAR and JSON auto-parser).
- **Live Progress & Score**: 4-step tracker (`Recon → Session → Matrix → PoC Lab`) and a circular Security Score gauge.
- **Zero-Payment Proof**: `Rs.0 → Rs.500` tamper-proof card with BEFORE / TAMPERED / AFTER / DIFF.
- **Real PDF Export**: `%PDF-1.4` Master PoC Report (never a `.json` download).
- **APK Surface Extraction**: filters third-party SDK domains and Java method names to surface real API routes.
- **Screen Recording Allowed**: `FLAG_SECURE` stays permanently disabled.
- **1,850+ Checks**, 16-check PoC lab, Copilot, and onion routing preserved.

## Layout

- `backend/` — FastAPI engine (`APP_VERSION = "7.0.0"`), scanners, PDF reporter, Railway config.
- `client_app/` — Flutter client (`7.0.0+50`).
- `admin_app/` — Flutter admin (`7.0.0+50`).
- `.github/workflows/build_apks.yml` — CI for signed client/admin APKs + native VPN service codegen.

## Local checks

```bash
python3 -m compileall -q backend
```
