# OBSIDIAN NEXUS (ONX)

Unified cyber intelligence and security operations platform: threat intelligence, SOC operations,
detection engineering, threat hunting, vulnerability management, authorized penetration testing,
digital forensics, multi-agent orchestration and workflow automation, behind one API and one console.

ONX takes concepts from six public projects (ARTEX, CAIRN, HexStrike AI, CyberStrikeAI, PentestGPT,
PentAGI) and implements them independently. It does not reproduce proprietary features of those
products. See `documentation/01-research-and-feature-matrix.md`.

## What is in the repository

| Path | Content |
|---|---|
| `backend/` | FastAPI API (`onx/`), Dramatiq worker, 11 agents, tool gateway, tests |
| `frontend/` | React + TypeScript console, 23 pages |
| `infrastructure/` | Nginx edge config, database SQL, Kubernetes manifests |
| `docker-compose.yml` | Full stack: PostgreSQL, Redis, OpenSearch, MinIO (S3), API, worker, frontend, Nginx |
| `docker-compose.sandbox.yml` | Optional override that lets the worker run security tools in containers |
| `documentation/` | Research matrix, architecture, installation guide |
| `PROJECT_STATUS.md` | What is done, partial, untested and next |

## Quick start (development, no Docker)

Requirements: Python 3.11+, Node.js 20+.

```sh
# API on :8000 with SQLite, inline jobs and the demonstration dataset
cd backend
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
ONX_SECRET_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(48))')" \
ONX_BOOTSTRAP_ADMIN_PASSWORD='Choose-A-Strong-Passw0rd!' \
ONX_LOAD_DEMO_DATA=true ONX_SANDBOX=disabled \
uvicorn onx.main:app --port 8000

# Console on :5173 (proxies /api and the WebSocket to :8000)
cd frontend
npm install
npm run dev
```

Sign in as `admin` with the bootstrap password. You must change it at first login.

## Full stack (Docker Compose)

```sh
cp .env.example .env          # set every secret
./scripts/gen-certs.sh        # self-signed TLS, or place real certificates in infrastructure/nginx/certs
docker compose up -d --build
docker compose exec -T postgres psql -U onx -d onx < infrastructure/database/harden.sql
```

Open `https://localhost`. Details, hardening and the tool sandbox are in
`documentation/03-installation.md`.

## Security model (summary)

* Sign-in with scrypt password hashes, TOTP MFA, short JWT access tokens, rotating refresh tokens,
  revocable sessions, login and API rate limits.
* RBAC with `module:verb` permissions on every endpoint. Agents run with the intersection of their
  own permissions and those of the user who launched them, so they cannot exceed that user.
* Offensive actions (tool execution, pentest steps) require an active engagement whose scope and
  rules of engagement cover every target, and a lab or authorized environment. High-impact actions
  wait for approval by a second person. A global kill switch refuses new tool runs and stops agents, missions and
  workflows at their next step.
* Tools run from typed argument schemas with no shell, in disposable containers with resource
  limits and a timeout. Every command line and result is recorded.
* The audit log is hash-chained and verifiable (`GET /api/audit/verify`). Evidence is write-once
  with a chain of custody.
* Connector secrets are encrypted at rest (Fernet) and never returned by the API.

## Demonstration data

`ONX_LOAD_DEMO_DATA=true` loads a synthetic dataset (RFC 5737 addresses, RFC 2606 domains). Every
demo record has `is_demo = true` and the console shows a DEMO marker on it. Demo data never
represents real attacks. Keep it disabled in production.

## Tests

```sh
cd backend && pip install -r requirements-dev.txt && python -m pytest tests -q
cd frontend && npm run build    # type check and production build
```

## Language models

Optional and pluggable: `none` (deterministic analytics only), `openai_compatible` (any
OpenAI-compatible endpoint, including local servers such as vLLM, LM Studio and LocalAI),
`anthropic`, `ollama`. Model output is always labelled and kept apart from observed facts.
