# NETSCOPE AI 2.0 — Phase 1 Technical Assessment

Date: 2026-12-24

## 1. Repository state at start

- `C:\NETSCOPE AI_2.0` contained only the `frontend` folder (React + TypeScript + Vite).
- No backend, no Electron shell, no tests for the backend, no docs, no scripts.
- `C:\NETSCOPE AI` was used only as a read-only reference (backend Python files and sample PCAP).

## 2. Frontend audit

Preserved (visual identity is good and was not redesigned):

- Theme tokens in `index.css`: red `#C8101E`, dark sidebar `#101114`, white workspace.
- `AppShell`, `Sidebar`, `Topbar`, `MetricCard`, `ErrorBoundary`, hero banner, cards, tables.
- All six pages: Dashboard, Network Monitor, Upload Capture, Reports, Settings, About.
- `AuthContext`, `CaptureContext`, `NotificationContext`, `SettingsContext`.
- `api.ts` already has URL allow-list validation, timeouts, 401 handling, offline detection, upload progress.

Problems found and fixed:

1. `tsc --noEmit` failed. `vitest` 2.x pulled a second copy of `vite`, which broke the shared type, and Node/Vite types were missing.
   - Fix: upgraded `vitest` to 3.x, added `@types/node`, added `vite/client` and `node` to `tsconfig.json` types.
2. Duplicate accessible name `Settings`: the sidebar item and topbar icon button both used `aria-label="Settings"`. This broke an existing unit test and screen-reader distinction.
   - Fix: topbar button is now `aria-label="Open Settings"`.
3. Dashboard and Network Monitor call real APIs only. No fake counters were found.

Open frontend engineering gaps (later phases):

- Reports are compiled in the browser from scan history and the active capture. They are not stored in SQLite, and export is `.txt` only (no PDF/JSON backend reports yet).
- The AI panel calls `/chat` (Anthropic-only backend), not a provider-switchable layer yet.
- No pages/controls yet for authorised host discovery, connection monitoring, Security Centre (users, audit log) or report history.
- No Electron wrapper yet.
- Global search only filters lists on pages that receive `searchQuery`; not every page uses it.

## 3. Backend assessment

The reference backend (FastAPI + SQLAlchemy async + SQLite + JWT + Argon2id + SlowAPI + TShark/Npcap helper) was copied into `backend/` and kept as the base. It is a solid base:

- `/` health, `/auth/*`, `/scan/*`, `/chat/*`, `/captures/*`.
- Argon2id password hashing, JWT with role claim (`is_admin`), invite-code signup, rate limits.
- Scan allow-list (`SCAN_ALLOWED_CIDRS`), CIDR limit, port limit.
- Capture upload validation (extension, magic bytes, size limit), TShark with binary parser fallback, live capture with a background reader task and per-user sessions.
- Capture/scan data is owned per user; admin checks are server-side.

Security fix applied:

- `require_admin` accepted an `X-Admin-Secret` header as an admin bypass. Removed. Admin access now requires a verified JWT with the admin role only.

Other notes:

- A stale developer database and `.env` were not copied. A new `.env` with fresh random secrets was generated for this project. It is excluded by `.gitignore`.
- AI is hard-wired to Anthropic. A provider-independent layer is planned for Phase 7.
- Audit logging table/endpoints do not exist yet.

## 4. What works now (verified)

- Backend starts, health returns `online`, TShark 4.6.10 is detected, interfaces are listed for an admin account.
- Admin signup via the startup invite code, login, `/auth/me`.
- Sample capture analysis (20 packets, TCP/DNS/HTTP), packet pagination, AI fallback summary, capture delete.
- Standard users get 403 on admin capture and invite endpoints.
- Frontend typecheck, 10 unit tests and production build pass.
- Backend 12 pytest tests pass.

## 5. Next milestones

1. Electron desktop shell with backend lifecycle and health indicator.
2. Host discovery and connection monitoring views.
3. Security Centre: roles UI, audit log, report storage and PDF/JSON export.
4. Provider-independent cloud AI layer with timeouts, rate-limit and error handling.
5. Playwright end-to-end run against a live backend.
