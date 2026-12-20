# KavachScan-Pro-V2

**KavachScan Pro V2 (v7.1.0)** — Ultra-clean 2-button executive dark UI + the Hacktool-all 11-Agent War Room, Render-ready with no admin panel (FastAPI + Flutter Client APK).

## Highlights

- **Executive 2-Button UI**: `🚀 RUN COMPLETE 1-TAP AUDIT` and `📄 Download Complete Master PoC PDF` — every manual tool lives in a collapsed `⚙️ Advanced Manual Tools & Settings` drawer.
- **Unified 1-Click Home**: one input (Website URL or APK file / installed app) and one `🚀 Start 1-Click 11-Agent Audit` button. APK parsing is capped at 30 seconds and extracted backend/website URLs are fed straight into the War Room.
- **Authorized Request Inspector & Replay Lab**: after the audit, every finding has `🧪 Open in Tamper Test Lab` — edit headers, JSON body and query parameters, replay against your own authorized target, compare original vs modified responses side by side with a JSON diff, and get a `Potential Server-Side Validation Gap` flag plus a fix patch.
- **11-Agent War Room** (`client_app/lib/agent_war_room_screen.dart`): pressing the 1-tap audit opens a live war room with 11 cartoon specialists, inter-agent chat, collapsible thinking/tracking lines, auto-scroll with a Jump-to-Live pill, a progress bar and a Security Score gauge.
- **Real-time streaming**: `POST /api/warroom/start`, `GET /api/warroom/stream/{job_id}` (SSE with a `: heartbeat` every 10s for Render's proxy) and `GET /api/warroom/events/{job_id}?since=<index>` polling fallback. The app reconnects automatically and shows a "Waking up Render 11-Agent Engine…" state on cold start.
- **Hacktool-all engine imported intact** under `backend/hacktool_engine/` from `akashtyagi534-tech/Hacktool-all` (`feat/memory-governor`): `agentic/`, `recon/`, `recon_orchestrator/`, `scanners/`, `skills/` and `AGENTS.md`, plus the `warroom/` adapter that runs only safe, authorized, non-destructive defensive checks.
- **Master PDF** (`%PDF-1.4`): executive summary + score, exact crack positions, the full 11-agent transcript and ready-to-apply fix patches.
- **Token Hunter**: `📡 Live VPN Sniff`, `🔑 APK Token Miner`, `📋 Paste cURL / HTTP`.
- **On-device fallback**: if the backend is offline the War Room replays locally with real Dart checks (reachability, security headers, cookie flags, safe exposure probes, secret patterns) and exports a local PDF.
- **Screen Recording Allowed**: `FLAG_SECURE` stays permanently disabled.
- **No admin panel**: the admin app and `/control-panel` route are removed; only the client app ships.

## Render deployment

`render.yaml` (Blueprint) + the root `Dockerfile` deploy the backend on Render:

1. Push to GitHub, then in Render choose **New → Blueprint** and select this repository.
2. The service binds `$PORT`, uses `/api/health` as its health check and starts uvicorn with a single worker (SSE + the in-memory war-room registry share state).
3. In the client app open **Settings → Backend URL**, paste the Render URL and tap **Test Connection**.

## Layout

- `backend/` — FastAPI engine, scanners, PDF reporter and the imported `hacktool_engine/`.
  - The vendored Hacktool-all tree keeps its production source (`agentic/`, `recon/`, `recon_orchestrator/`, `scanners/`, `skills/`, `AGENTS.md`). Upstream test suites and fixtures are excluded from the deployed copy: they are not needed at runtime and contain synthetic credential vectors that trip GitHub secret push protection.
- `client_app/` — Flutter client (`7.1.0+51`).
- `.github/workflows/build_apks.yml` — builds and releases only `KavachScan-Client-arm64.apk`.
- `render.yaml`, `Dockerfile` — Render Blueprint and production image.

## Local checks

```bash
python3 -m compileall -q backend
```
