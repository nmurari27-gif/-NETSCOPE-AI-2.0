# NETSCOPE AI `v0.1.0-beta.1` — Draft Release Notes

> **Status:** Draft (not yet published, tagged, or pushed).

NETSCOPE AI is a locally hosted, open-source cybersecurity investigation and network monitoring platform for Windows 11. This first public beta brings together local packet capture analysis, deterministic threat detection, optional bring-your-own-key (BYOK) AI-assisted investigation, and explicit evidence-privacy controls.

## Highlights

- **Fully usable offline / without an API key:** Upload PCAP/PCAPNG captures, run scoped port scans, inspect packet telemetry, and execute deterministic local investigations with zero cloud dependency.
- **Deterministic Investigation Engine (Phase 2C.1):** Eleven deterministic detection rules correlating packet captures and scan jobs, persisted with lifecycle events, evidence references, severity, confidence, limitations, and JSON evidence package export.
- **Optional AI Investigation Workflow (Phase 2C.2):** Integrated into the Reports page (`InvestigationPanel`). Supports sanitized evidence preview, explicit digest-bound consent (approve/reject, single-use), optional Gemini/Anthropic provider integration, rejection of fabricated evidence/finding references, persisted AI run history, and clear separation between deterministic and AI-generated findings.
- **Privacy & Safety Controls:** Redaction of credentials/keys/emails, IP/MAC/hostname pseudonymization, prompt-injection boundary markers, conservative local quota accounting (`netscope_usage.db`), Argon2id + JWT authentication, rate limiting, and `SCAN_ALLOWED_CIDRS` scoping.
- **Phase 2C.3 Release Readiness:**
  - Security audit and targeted fixes: sanitized unexpected AI error messages in `backend/ai_investigation.py`, API-key redaction and truncation in `backend/providers/anthropic_provider.py`, baseline HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`) in `backend/main.py`, and `.gitignore` exclusion for `*.pcap`, `*.pcapng`, `*.cap` (retaining synthetic `sample_capture.pcap`).
  - Added `LICENSE` (MIT for project source code), `THIRD_PARTY_NOTICES.md`, `SECURITY.md`, `CONTRIBUTING.md`, and refreshed `README.md`.

## Verification Snapshot (Release Readiness Pass)

- Backend `pytest`: **PASS** (177 passed)
- Frontend typecheck (`tsc --noEmit`): **PASS**
- Frontend unit/UI tests (`vitest run`): **PASS** (13 passed)
- Frontend production build (`tsc -b && vite build`): **PASS**
- Python syntax check (`py_compile`): **PASS**
- Fresh disposable installation DB init, idempotent restart, and security headers: **PASS** (see final report)
- Interactive live Chrome UI walkthrough (`chrome_devtools` MCP unavailable in session): **NOT TESTED**
- Live Google Gemini API inference (no key configured in test environment): **NOT TESTED**

## Known Limitations

- Beta software intended for local loopback use (`127.0.0.1`), not internet-facing multi-tenant deployment.
- Reports currently export deterministic evidence packages as JSON and audit reports as TXT; stored PDF/HTML investigation reports are planned for a later phase.
- Database schema uses additive `Base.metadata.create_all` initialization (no Alembic migration history yet).
- Access tokens are stored in `localStorage` alongside an `HttpOnly` cookie, and logout clears the cookie without server-side JWT revocation.
- Live interface capture requires Wireshark/TShark and Npcap installed separately on Windows.
- Users who opt into Gemini BYOK must supply their own key and comply with Google's Gemini API Additional Terms of Service.
