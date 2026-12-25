# NETSCOPE AI (`v0.1.0-beta.1` Ready)

Open-source, locally hosted cybersecurity investigation and network monitoring platform for Windows 11.

NETSCOPE AI remains fully useful **without an API key, cloud provider, or internet connection**. Cloud AI is strictly optional (bring your own key) and requires explicit, single-use, digest-bound approval of the sanitized evidence preview before anything leaves your machine.

- `frontend/` — React + TypeScript + Vite (white/silver/red `#C8102E`, dark sidebar `#101114`).
- `backend/` — Python + FastAPI + SQLAlchemy (async SQLite) + optional TShark/Npcap.
- `docs/` — technical assessment, verification artifacts, and draft release notes.
- `scripts/` — Windows helper scripts (`run-backend.cmd`, `run-frontend.cmd`, `test.cmd`).

## Capabilities

| Local (No Cloud / No API Key Required) | Optional Cloud AI (BYOK + Explicit Consent) |
| --- | --- |
| Argon2id + JWT authentication, invite codes, roles | Sanitized evidence preview before transmission |
| PCAP / PCAPNG / CAP upload & binary/TShark parsing | Digest-bound approve/reject workflow (single-use) |
| Packet pagination, protocol stats, live capture (admin + Npcap) | Google Gemini adapter (`gemini-3.8-flash` default) |
| Scoped TCP port scanning (`SCAN_ALLOWED_CIDRS`) | Anthropic Claude adapter (`claude-sonnet-4-5`) |
| 11 deterministic detection rules & evidence correlation | AI-generated findings validated against real evidence IDs |
| Investigation lifecycle, history, JSON package export | Persisted AI run history separate from deterministic findings |
| Audit reports archive (TXT export) & grounded local chat | Persistent local request quota protection (`netscope_usage.db`) |

## Architecture Overview

- **Backend API (`backend/main.py`):** FastAPI routers for `/auth`, `/scan`, `/captures`, `/chat`, and `/investigations` (including `/investigations/{id}/ai/*`).
- **Database (`backend/database.py`, `backend/models.py`):** Async SQLAlchemy on SQLite (`netscope.db`), initialized additively on startup via `Base.metadata.create_all`. Local AI request accounting lives in a separate SQLite file (`netscope_usage.db`).
- **Deterministic Engine (`backend/investigation_engine.py`, `backend/detection_rules.py`):** Correlates stored captures and scan jobs into findings backed by local evidence IDs.
- **AI Investigation Layer (`backend/ai_investigation.py`, `backend/privacy.py`, `backend/consent.py`, `backend/providers/`):** Provider-independent abstraction with redaction, pseudonymization, prompt-injection delimiters, explicit preview approval, and fabricated-reference rejection.
- **Frontend (`frontend/src/`):** Dashboard, Network Monitor, Upload Capture, Reports (including `InvestigationPanel` for both local deterministic and optional AI workflows), Settings, and About.

## Prerequisites (Windows 11)

Verified environment versions:
- **Python:** `3.12.10` (3.12 recommended)
- **Node.js:** `20.18.0` (20+ recommended) / **npm:** `10.8.2`
- **Optional — Wireshark (TShark) + Npcap:** Tested with TShark `4.6.10`. Without TShark, uploaded PCAP/PCAPNG files fall back to the built-in binary parser; live interface capture requires TShark + Npcap.

## Clean Windows Installation & Startup

1. **Install backend dependencies:**
   ```cmd
   cd backend
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   pip install pytest pytest-asyncio
   ```
2. **Configure local environment (`backend\.env`):**
   Copy `backend\.env.example` to `backend\.env` and generate **two distinct** 64-char hex secrets:
   ```cmd
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
   Set `JWT_SECRET` and `ADMIN_SECRET_KEY` in `backend\.env`. Leave `AI_PROVIDER=` and `GEMINI_API_KEY=` blank for local-only mode. **Never commit `backend\.env`.**
   If TShark is installed in a non-default location, set `TSHARK_PATH=C:\Path\To\tshark.exe`.
3. **Install frontend dependencies:**
   ```cmd
   cd frontend
   npm ci
   ```
4. **Start the backend (`http://127.0.0.1:8000`):**
   ```cmd
   scripts\run-backend.cmd
   ```
   On first start with a fresh database, the backend creates `backend\netscope.db` and logs a one-time admin invite code:
   `Generated initial admin invite code: NETSCOPE-...`
   Open **Sign In → Register (Invite Code)** to create the initial admin account.
   Interactive API docs are available locally at `http://127.0.0.1:8000/docs`.
5. **Start the frontend (`http://127.0.0.1:5173`):**
   ```cmd
   scripts\run-frontend.cmd
   ```
   Open `http://127.0.0.1:5173` in your browser.

> **Note:** On Windows, `scripts\run-backend.cmd` invokes `python -m uvicorn main:app`. If using a `.venv`, activate it in the same terminal before running the script.

## Testing

Run backend tests, TypeScript typecheck, and frontend tests using Windows CMD:
```cmd
scripts\test.cmd
```
(From another shell, run `cmd /c scripts\test.cmd`.)

Or run individually:
```cmd
cd backend && python -m pytest -q
cd frontend && npm run typecheck && npm test && npm run build
```

## Optional Cloud AI & Evidence Privacy

Cloud AI is **off by default**. To enable Google Gemini (BYOK):
1. Create your own key in Google AI Studio: https://aistudio.google.com/apikey
2. Set in local `backend\.env` (never commit):
   - `AI_PROVIDER=gemini`
   - `GEMINI_API_KEY=<your-key>`
   - `GEMINI_MODEL=gemini-3.8-flash` (or `gemini-3.5-flash-lite`)
3. Restart the backend.

**What may be sent when you explicitly approve a preview:**
- A bounded, sanitized JSON evidence package (redacted credentials/keys/emails, pseudonymized IPs/MACs/hostnames, rule summaries, and bounded packet/scan metadata wrapped in untrusted-evidence boundary markers).
- Raw PCAP binaries and unredacted secrets are **never** uploaded.
- You always see the exact sanitized preview, provider, model, privacy warning, and preview digest before clicking **Approve Cloud Transmission**. Rejecting keeps full local analysis available.

**Free-tier safeguards & terms:** Defaults are `GEMINI_REQUESTS_PER_MINUTE=4`, `GEMINI_REQUESTS_PER_DAY=18`, `GEMINI_MAX_OUTPUT_TOKENS=1024`, `GEMINI_MAX_CONTEXT_CHARS=12000`, `GEMINI_TIMEOUT_SECONDS=30`. Unpaid Gemini API content may be used to improve Google products and read by human reviewers. Do not send confidential or sensitive data. Review Google's Gemini API Additional Terms of Service (https://ai.google.dev/gemini-api/terms), including 18+ age requirements, business/professional use terms, and EEA/Switzerland/UK paid-service requirements. NETSCOPE never enables billing automatically.

## Known Limitations (`v0.1.0-beta.1` Readiness)

- Local single-host beta; not hardened for internet-facing multi-tenant deployment.
- Live Gemini API inference and interactive Chrome automation checks are tracked separately in release testing notes (`docs/RELEASE_NOTES_v0.1.0-beta.1.md`).
- Database uses additive `Base.metadata.create_all` initialization (no Alembic migrations yet).
- Token storage uses `localStorage` alongside an `HttpOnly` cookie; logout clears the cookie without server-side JWT revocation.
- Stored PDF/HTML investigation reports, host discovery UI, connection monitoring UI, and Security Centre admin UI are planned for future phases.

## License & Security

- **License:** MIT License for NETSCOPE AI source code — see [LICENSE](LICENSE). Third-party dependencies and external tools remain under their own licenses — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Security:** See [SECURITY.md](SECURITY.md) for responsible disclosure and known limitations.
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md).
