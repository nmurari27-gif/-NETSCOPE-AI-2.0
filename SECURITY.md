# Security Policy

## Supported Versions

| Version | Status |
| --- | --- |
| `v0.1.0-beta.1` (pre-release) | Active beta fixes |
| Earlier development checkpoints | Not supported for security fixes |

NETSCOPE AI is a locally hosted beta platform intended for authorized network
monitoring and defensive investigation on Windows 11. It is not yet hardened
for multi-tenant public internet exposure.

## Reporting a Vulnerability

Please **do not** open a public issue containing exploit details, credentials,
packet captures, or private network data.

1. Use the repository host's private vulnerability reporting channel (for
   example, GitHub Security Advisories once published) or contact the project
   maintainer privately.
2. Include:
   - Affected component/file and reproduction steps (using synthetic data only).
   - Impact assessment and suggested remediation, if known.
   - Version/commit hash.
3. Never send real API keys, `.env` files, personal PCAPs, or SQLite databases.

## Security Design Summary

- **Loopback-only default:** Backend binds to `127.0.0.1:8000` and frontend to `127.0.0.1:5173`.
- **Authentication:** Argon2id password hashing, invite-code signup, signed JWTs (HS256/384/512) with strong high-entropy `JWT_SECRET` and distinct `ADMIN_SECRET_KEY`, and SlowAPI rate limits.
- **Default-deny cloud AI:** No cloud provider is active without explicit BYOK configuration in local `backend/.env`. Every outbound AI call requires explicit user approval bound to the SHA-256 digest of the exact sanitized evidence preview, consumed once per request.
- **Privacy & prompt-injection defense:** `backend/privacy.py` redacts credentials/emails/keys, pseudonymizes IPs/MACs/hostnames, and wraps untrusted evidence inside boundary markers. AI findings with fabricated `supporting_evidence_ids` or `supporting_finding_ids` are dropped.
- **Safe subprocess & upload handling:** TShark runs with argument lists (`shell=False`), isolated temp `WIRESHARK_CONFIG_DIR`, extension allowlist (`.pcap`, `.pcapng`, `.cap`), magic-byte validation, and streaming size caps.
- **Scan scope allowlist:** Port scanning is restricted to `SCAN_ALLOWED_CIDRS` (default: loopback + RFC1918 private ranges).
- **Defensive HTTP headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

## Known Beta Limitations

- **Token storage & stateless logout:** Access tokens are stored in `localStorage` in addition to an `HttpOnly` cookie, and `/auth/logout` clears the cookie without server-side JWT revocation (tokens remain valid until `ACCESS_TOKEN_EXPIRE_MINUTES` expires).
- **Initial admin invite code:** On a completely fresh database, the generated one-time admin invite code is printed to the backend startup log for initial local onboarding.
- **Process-local consent store:** Pending cloud approvals are held in memory; restarts clear unconsumed approvals (fail-safe/default-deny).
- **No automated database migrations (Alembic):** Tables are created additively via SQLAlchemy `Base.metadata.create_all` on startup.
- **Optional public-IP threat intel:** If `SCAN_ALLOWED_CIDRS` is manually expanded to include public IPs, open-port enrichment queries `https://ipwhois.app/json/{ip}`. Default private/loopback scopes skip this lookup.
- **User-supplied Gemini eligibility:** Users configuring Gemini BYOK must comply with Google's Gemini API Additional Terms of Service (including age, business-use, and regional paid-service terms). NETSCOPE never enables billing automatically.
