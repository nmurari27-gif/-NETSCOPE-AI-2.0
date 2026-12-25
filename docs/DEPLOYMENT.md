# NETSCOPE AI 2.0 — Production Deployment Guide

## 1. Production Configuration

### Required Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `APP_ENV` | Yes | Must be `production` |
| `JWT_SECRET` | Yes | 64-char hex, high entropy (distinct from ADMIN_SECRET_KEY) |
| `ADMIN_SECRET_KEY` | Yes | 64-char hex, high entropy (distinct from JWT_SECRET) |
| `CORS_ORIGINS` | Yes | Comma-separated explicit origins (no `*`) |
| `COOKIE_SECURE` | Yes | Must be `true` in production |
| `DATABASE_URL` | Yes | SQLite or PostgreSQL connection string |
| `HOST` | No | Default `127.0.0.1` |
| `PORT` | No | Default `8000` |
| `RELOAD` | No | Must be `false` in production |
| `AI_PROVIDER` | No | Empty, `anthropic`, or `gemini` |
| `ANTHROPIC_API_KEY` | No | Backend-only, never in frontend |
| `GEMINI_API_KEY` | No | Backend-only, never in frontend |
| `TSHARK_PATH` | No | Absolute path to TShark binary (Windows) |
| `SCAN_ALLOWED_CIDRS` | No | Comma-separated CIDR allowlist |
| `SSL_CERTFILE` | No | Path to TLS certificate (optional direct HTTPS) |
| `SSL_KEYFILE` | No | Path to TLS private key (optional direct HTTPS) |

### Generate Strong Secrets

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Run this twice to generate distinct values for `JWT_SECRET` and `ADMIN_SECRET_KEY`.

### Validate Production Config

```bash
cd backend
# Copy template
cp .env.production.example .env
# Edit .env with your values
# Then validate by starting the backend:
python -m uvicorn main:app
```

The application will fail to start if:
- `JWT_SECRET` or `ADMIN_SECRET_KEY` are weak or identical
- `APP_ENV=production` with `RELOAD=true`
- `APP_ENV=production` with `COOKIE_SECURE=false`
- `APP_ENV=production` with wildcard CORS (`*`)
- `JWT_ALGORITHM` is not in `HS256`, `HS384`, `HS512`

### Secure Cookie Enforcement

In production (`APP_ENV=production`), `COOKIE_SECURE=true` is enforced by the config validator. Cookies are:
- `HttpOnly`: Yes (prevents JavaScript access)
- `Secure`: Yes (HTTPS only)
- `SameSite`: `strict` (default)
- `Path`: `/`

### Debug Mode

- `RELOAD` must be `false` in production
- FastAPI docs (`/docs`, `/redoc`) are available by default; disable in production by setting `docs_url=None` and `redoc_url=None` in `main.py` if not needed
- No debug logging is enabled by default (`echo=False` in database engine)

### Secret Exposure Prevention

- API keys (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) are backend-only
- Secrets are never logged (verified in `ai_investigation.py` and `anthropic_provider.py`)
- Frontend `fs.strict` denies `.env`, `.env.*`, `*.key`, `*.pem`, `*.db` files
- `.gitignore` excludes `.env`, `*.db`, `*.db-wal`, `*.db-shm`

## 2. Database Readiness

### Current Configuration

- **Engine**: SQLite via `sqlite+aiosqlite`
- **File**: `backend/netscope.db`
- **Initialization**: `Base.metadata.create_all` (additive, non-destructive)
- **Tables**: 15 tables including users, captures, scans, investigations, chat sessions

### SQLite vs PostgreSQL Evaluation

| Factor | SQLite | PostgreSQL |
|--------|--------|------------|
| Single-user local | Supported | Overkill |
| Concurrent users | Limited (file-level locking) | Recommended |
| Backup | File copy | pg_dump |
| Migration | Not needed (create_all) | Alembic recommended |
| Hosting | Any filesystem | Requires PostgreSQL server |

**Recommendation**: SQLite is sufficient for single-user or low-concurrency deployments. For multi-tenant production with concurrent users, migrate to PostgreSQL with `postgresql+asyncpg`.

### Migration Requirements (if switching to PostgreSQL)

1. Install `asyncpg`: `pip install asyncpg`
2. Update `DATABASE_URL` in `.env`: `postgresql+asyncpg://user:password@host:5432/netscope`
3. Run `Base.metadata.create_all` on first startup (tables will be created)
4. Migrate existing data using a script (not included; preserve `netscope.db` backup)
5. Update backup procedures to use `pg_dump`

### Backup and Recovery

**SQLite backup:**
```bash
# Create backup
cp backend/netscope.db backups/netscope.db.bak
# Verify SHA-256
sha256sum backend/netscope.db backups/netscope.db.bak
```

**Recovery procedure:**
1. Stop the backend
2. Replace `backend/netscope.db` with the backup file
3. Start the backend
4. Verify user data and admin invite codes

**Backup location**: Store backups outside the temporary directory. Recommended: `backups/` directory in the project root or a dedicated backup volume.

## 3. Infrastructure

### Backend Hosting Requirements

- **Runtime**: Python 3.12+
- **Dependencies**: `pip install -r requirements.txt`
- **Port**: 8000 (configurable via `PORT`)
- **Binding**: `127.0.0.1` by default (loopback-only)
- **Process manager**: Use `uvicorn` directly or via a process manager (systemd, supervisord, PM2)
- **Workers**: For production, use `uvicorn main:app --workers 4` (requires gunicorn on Linux)

### Frontend Hosting Requirements

- **Build**: `npm ci && npm run build`
- **Output**: `frontend/dist/` (static files)
- **Server**: Any static file server (nginx, Apache, Caddy, Vercel, Netlify)
- **API URL**: Set `VITE_API_BASE_URL` at build time to the production API URL

### HTTPS and Reverse Proxy

**Recommended architecture**: Backend on `127.0.0.1:8000`, frontend served by reverse proxy on `443`.

**Nginx example:**
```nginx
server {
    listen 443 ssl;
    server_name your-domain.com;

    ssl_certificate /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    # Frontend static files
    location / {
        root /path/to/frontend/dist;
        try_files $uri $uri/ /index.html;
    }

    # Backend API proxy
    location /api/ {
        proxy_pass http://127.0.0.1:8000/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

**Direct HTTPS (uvicorn with SSL):**
```bash
python -m uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-certfile /path/to/cert.pem --ssl-keyfile /path/to/key.pem
```

### TShark/Npcap Requirements (Live Capture)

- **Windows**: Install Wireshark (includes TShark) and Npcap
- **TShark path**: Set `TSHARK_PATH=C:\Program Files\Wireshark\tshark.exe` in `.env`
- **Without TShark**: PCAP/PCAPNG/CAP files can still be uploaded and parsed via the built-in binary parser
- **Live capture**: Requires TShark + Npcap (admin only)
- **Permissions**: TShark runs with argument lists (`shell=False`), no shell injection risk

### File Storage and Permissions

- **Database files**: `netscope.db`, `netscope_usage.db` (SQLite mode)
- **Temp files**: Used for PCAP analysis, cleaned up after processing
- **Permissions**: Backend process needs read/write access to the database directory
- **Backup directory**: Create `backups/` at project root for persistent backups

## 4. AI Configuration

### Provider Configuration

| Provider | Required Env Vars | Notes |
|----------|-------------------|-------|
| None (default) | None | Local-only mode, no cloud AI |
| Gemini | `AI_PROVIDER=gemini`, `GEMINI_API_KEY` | BYOK, user's own key |
| Anthropic | `AI_PROVIDER=anthropic`, `ANTHROPIC_API_KEY` | BYOK, user's own key |

### API Key Security

- Keys are stored in `backend/.env` only
- Keys are never exposed in frontend code or logs
- Keys are never committed to version control (`.gitignore` excludes `.env`)
- Keys are read by the backend at startup and passed to provider adapters

### User Consent Requirements

- Cloud AI requires explicit per-preview user approval
- Approval is bound to SHA-256 digest of the sanitized evidence preview
- Approval is single-use (consumed once per analyze call)
- No cloud transmission occurs without user consent
- Consent store is process-local (restarts clear pending approvals, fail-safe)

### Graceful Operation Without AI Provider

- When no provider is configured, AI endpoints return `409 Conflict` (provider unavailable)
- Local deterministic analysis still works fully
- Chatbot operates in local mode
- No errors or degraded UX for users

## 5. Release Preparation

### Production Frontend Build

```bash
cd frontend
npm ci
VITE_API_BASE_URL=https://your-api-domain.com npm run build
```

Output: `frontend/dist/` (static files ready for deployment)

### Backend Production Startup

```bash
cd backend
# Set production .env
cp .env.production.example .env
# Edit .env with real values
# Start backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --workers 4
```

Or using the provided script:
```cmd
scripts\run-backend.cmd
```

### Health Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Health check (status, platform, version) |
| `/captures/status` | GET | Capture engine status (TShark availability) |
| `/chat/cloud/status` | GET | AI provider availability and model info |

### Deployment Checklist

- [ ] Copy `backend/.env.production.example` to `backend/.env`
- [ ] Generate distinct `JWT_SECRET` and `ADMIN_SECRET_KEY` (64-char hex)
- [ ] Set `APP_ENV=production`
- [ ] Set `COOKIE_SECURE=true`
- [ ] Set `RELOAD=false`
- [ ] Set `CORS_ORIGINS` to explicit production origins (no `*`)
- [ ] Configure `DATABASE_URL` (SQLite or PostgreSQL)
- [ ] Set `TSHARK_PATH` if TShark is installed
- [ ] Set `SCAN_ALLOWED_CIDRS` for the target network
- [ ] Configure `AI_PROVIDER` and API key if using cloud AI
- [ ] Create `backups/` directory and create initial database backup
- [ ] Build frontend: `cd frontend && npm ci && npm run build`
- [ ] Set `VITE_API_BASE_URL` for frontend build
- [ ] Start backend and verify health endpoint
- [ ] Verify login with admin invite code
- [ ] Verify no secrets in logs

### Rollback Procedure

1. **Stop the backend process**
2. **Restore database**: Copy backup to `backend/netscope.db`
   ```bash
   cp backups/netscope.db.bak backend/netscope.db
   ```
3. **Restore frontend**: Revert `frontend/dist/` to previous build
4. **Restart backend**
5. **Verify health endpoint**: `curl http://127.0.0.1:8000/`
6. **Verify login** with known credentials

### Temporary QA Configurations Removed

- No test-specific configurations in production code
- No hardcoded secrets or credentials
- No debug endpoints enabled
- No localhost-only origins in production CORS (must be explicitly set)

## 6. Final Report

### Production Readiness Status

**READY for production deployment** with the following conditions:

1. Strong secrets must be generated and set (not the default development values)
2. CORS origins must be explicitly configured for the production domain
3. Database backup must be created before first production start
4. Frontend must be built with correct `VITE_API_BASE_URL`

### Files Created/Modified

| File | Action | Description |
|------|--------|-------------|
| `backend/.env.production.example` | Created | Production environment template |
| `docs/DEPLOYMENT.md` | Created | Deployment guide |
| `backups/netscope.db.bak` | Created | Persistent database backup |

### Database Recommendations

- **SQLite**: Suitable for single-user or low-concurrency deployments
- **PostgreSQL**: Recommended for multi-tenant or high-concurrency production
- **Migration**: Use Alembic for schema changes (currently uses `create_all`)
- **Backup**: File copy for SQLite, `pg_dump` for PostgreSQL

### Remaining Blockers

1. **Alembic migrations**: Not yet implemented. Schema changes rely on `create_all` (additive only). For production, implement Alembic before schema changes.
2. **Server-side JWT revocation**: Logout clears cookie but tokens remain valid until expiry. Implement token blacklist for production.
3. **Multi-tenant hardening**: Current design is single-host. For internet-facing deployment, additional hardening needed (rate limiting per user, session management).
4. **Frontend API URL**: Must be set at build time via `VITE_API_BASE_URL`.

### Exact Deployment Instructions

```bash
# 1. Prepare backend
cd backend
cp .env.production.example .env
# Edit .env: set JWT_SECRET, ADMIN_SECRET_KEY, CORS_ORIGINS, etc.
# Generate secrets:
python -c "import secrets; print(secrets.token_hex(32))"

# 2. Create backup
mkdir -p ../backups
cp netscope.db ../backups/netscope.db.bak

# 3. Build frontend
cd ../frontend
npm ci
VITE_API_BASE_URL=https://your-api-domain.com npm run build

# 4. Start backend
cd ../backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --workers 4

# 5. Verify
curl http://127.0.0.1:8000/
```
EOF
echo "Deployment guide created"