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

## Current status (Phase 1 milestone)

Working and verified: backend health, auth (Argon2id + JWT + invite codes + roles), capture upload/sample analysis, TShark packet parsing, localhost port scan, grounded AI fallback chat, capture store and pagination, frontend typecheck/tests/build, live smoke run.

Not yet built: Electron shell, host discovery UI, connection monitoring UI, Security Centre (audit log, user admin UI), stored PDF/JSON reports, multi-provider cloud AI layer. See `docs/TECHNICAL_ASSESSMENT.md`.
