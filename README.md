# NETSCOPE AI 2.0

AI-powered network monitoring, investigation and cybersecurity platform for Windows 11.

- `frontend/` — React + TypeScript + Vite (visual identity locked: white/silver/red `#C8102E`, dark sidebar `#101114`).
- `backend/` — Python + FastAPI + SQLAlchemy (async SQLite) + TShark/Npcap.
- `docs/` — technical assessment and notes.
- `scripts/` — helper start/test scripts.
- Reference original: `C:\NETSCOPE AI` (untouched).

## Prerequisites

- Python 3.12 with `pip install -r backend/requirements.txt` and `pip install pytest pytest-asyncio`.
- Node.js 20+.
- Wireshark (TShark) + Npcap for live capture. Live capture needs a Windows account that can use Npcap.
- `backend/.env` with strong random secrets. Copy `backend/.env.example` and set `JWT_SECRET` and `ADMIN_SECRET_KEY` (two different 64-char hex values):

```
python -c "import secrets; print(secrets.token_hex(32))"
```

Do not commit `backend/.env`.

## Run (development)

1. Backend on `http://127.0.0.1:8000`:

```
scripts\run-backend.cmd
```

2. Frontend on `http://127.0.0.1:5173`:

```
scripts\run-frontend.cmd
```

On first backend start, the log prints the one-time admin invite code:
`Generated initial admin invite code: NETSCOPE-...`
Use it in Sign In → Register (Invite Code) to create the first administrator.
Windows administrator rights are separate from the application admin role.

## Test

```
scripts\test.cmd
```

Or manually:

```
cd backend && python -m pytest -q
cd frontend && npm run typecheck && npm test
```

## Optional cloud AI (bring your own key)

Cloud AI is optional and off by default. Local analysis works without an API key.

### Google Gemini (BYOK)

1. Create your own API key in Google AI Studio: https://aistudio.google.com/apikey
2. Set these values in your local `backend/.env` (never commit this file):
   - `AI_PROVIDER=gemini`
   - `GEMINI_API_KEY=` your own key
   - `GEMINI_MODEL=gemini-3.8-flash` (recommended for the initial investigation workload)
3. Alternative model: `GEMINI_MODEL=gemini-3.5-flash-lite`. Model selection is explicit; NETSCOPE does not switch models automatically. `gemini-2.5-flash` is deprecated by Google and should not be selected.
4. Restart the backend. Without a key, NETSCOPE stays in local mode and shows `Local analysis`.

Free-tier safeguards: `GEMINI_REQUESTS_PER_MINUTE=4`, `GEMINI_REQUESTS_PER_DAY=18`, `GEMINI_MAX_OUTPUT_TOKENS=1024`, `GEMINI_MAX_CONTEXT_CHARS=12000`, `GEMINI_TIMEOUT_SECONDS=30`. Adjust them to your own Google AI Studio project quota. NETSCOPE never enables billing or switches to a paid model automatically. Local request counts are stored in a dedicated SQLite file `netscope_usage.db` next to the main database (table `ai_usage_events`) and survive restarts without changing existing NETSCOPE records; Google's own quota is authoritative.

Every cloud request needs an explicit approval of the exact sanitized preview. Before approval, NETSCOPE shows the provider, model, privacy warning, sanitized prompt and history, and sanitized context. Unpaid Gemini API content may be used to improve Google products, and human reviewers may read it. Do not send confidential or sensitive information. Google's Gemini API Additional Terms of Service (https://ai.google.dev/gemini-api/terms) require users to be 18 years or older, forbid directing API clients to people under 18, and limit use to professional or business development rather than consumer use. The terms also state that you may use only Paid Services when making API clients available to users in the European Economic Area, Switzerland, or the United Kingdom. For those regions, the paid-service data-use terms apply to all services, including unpaid Gemini API quota. NETSCOPE never enables billing. Review the current terms and your project eligibility before use.

## Current status (Phase 1 milestone)

Working and verified: backend health, auth (Argon2id + JWT + invite codes + roles), capture upload/sample analysis, TShark packet parsing, localhost port scan, grounded AI fallback chat, capture store and pagination, frontend typecheck/tests/build, live smoke run.

Not yet built: Electron shell, host discovery UI, connection monitoring UI, Security Centre (audit log, user admin UI), stored PDF/JSON reports, multi-provider cloud AI layer. See `docs/TECHNICAL_ASSESSMENT.md`.
