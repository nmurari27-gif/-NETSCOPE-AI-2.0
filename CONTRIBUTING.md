# Contributing to NETSCOPE AI

Thank you for helping improve NETSCOPE AI.

## Local Development Setup (Windows 11)

1. Install Python 3.12+ and Node.js 20+.
2. Install backend dependencies:
   ```cmd
   cd backend
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt pytest pytest-asyncio
   ```
3. Copy `backend\.env.example` to `backend\.env` and generate two distinct 64-char hex values for `JWT_SECRET` and `ADMIN_SECRET_KEY`:
   ```cmd
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
4. Install frontend dependencies:
   ```cmd
   cd frontend
   npm ci
   ```
5. Run the test suite:
   ```cmd
   scripts\test.cmd
   ```

## Guidelines

- **Protect existing behavior:** Keep changes minimal, focused, and reversible. Do not perform broad refactors without prior discussion.
- **Preserve the frontend design:** The white/silver/red theme (`#C8102E` accent, `#101114` sidebar) and existing navigation layout are intentional. Add controls using existing component styles.
- **Never commit secrets or private data:** Do not commit `.env` files, API keys, tokens, SQLite databases, logs, or personal `.pcap`/`.pcapng` files. Use synthetic fixtures for tests.
- **Privacy first:** All cloud AI features must remain optional, use sanitized evidence previews, require explicit digest-bound consent, and preserve full local functionality without an API key.
- **Honest verification:** Clearly distinguish `PASS`, `FAIL`, `NOT TESTED`, and `BLOCKED` checks in pull requests. Never claim live cloud inference passed when only mocks were tested.
