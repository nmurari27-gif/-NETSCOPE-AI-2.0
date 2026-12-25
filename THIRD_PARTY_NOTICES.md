# Third-Party Notices

NETSCOPE AI's own source code is licensed under the MIT License (see `LICENSE`).
The third-party packages and external tools listed below are **not** covered by
NETSCOPE AI's MIT license; each remains subject to its own license terms.

Versions and licenses below were inspected directly from the local Python
environment and `frontend/package-lock.json` on 2026-12-25.

## Backend Python Dependencies (`backend/requirements.txt`)

| Package | Inspected Version | License |
| --- | --- | --- |
| `fastapi` | 0.162.5 | MIT |
| `uvicorn` | 0.54.0 | BSD-3-Clause |
| `SQLAlchemy` | 2.1.8 | MIT |
| `aiosqlite` | 0.22.1 | MIT |
| `asyncpg` | 0.29.0 | Apache-2.0 |
| `pydantic` | 2.14.3 | MIT |
| `pydantic-settings` | 2.16.2 | MIT |
| `argon2-cffi` | 25.1.0 | MIT |
| `PyJWT` | 2.15.1 | MIT |
| `slowapi` | 0.1.10 | MIT |
| `httpx` | 0.28.1 | BSD-3-Clause |
| `anthropic` | 2.8.0 | Apache-2.0 |
| `google-genai` | 3.12.0 | Apache-2.0 |

## Frontend JavaScript / TypeScript Dependencies (`frontend/package.json`)

| Package | Inspected Version | License |
| --- | --- | --- |
| `react` | 18.3.1 | MIT |
| `react-dom` | 18.3.1 | MIT |
| `lucide-react` | 0.475.0 | ISC |
| `vite` | 6.4.6 | MIT |
| `typescript` | 5.9.3 | Apache-2.0 |
| `vitest` | 3.2.7 | MIT |
| `@playwright/test` | 1.66.1 | Apache-2.0 |

## External Optional Runtime Tools (Not Bundled)

- **Wireshark / TShark** (tested with TShark 4.6.10): GPL-2.0-or-later. Users install Wireshark separately on Windows; NETSCOPE invokes `tshark` as an external subprocess.
- **Npcap**: Npcap License (free for limited personal/internal use; commercial/redistribution terms apply separately). Required only for live interface capture on Windows.

Transitive dependencies are resolved in your Python environment and
`frontend/package-lock.json` and remain under their respective upstream licenses.
