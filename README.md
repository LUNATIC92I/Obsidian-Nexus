# OBSIDIAN NEXUS (ONX)

Unified cyber intelligence and security operations platform: threat intelligence, SOC operations,
detection engineering, threat hunting, vulnerability management, authorized penetration testing,
digital forensics, multi-agent orchestration and workflow automation, behind one API and one console.

ONX takes concepts from six public projects (ARTEX, CAIRN, HexStrike AI, CyberStrikeAI, PentestGPT,
PentAGI) and implements them independently. It does not reproduce proprietary features of those
products. See `documentation/01-research-and-feature-matrix.md`.

## Install in one command

```sh
curl -fsSL https://raw.githubusercontent.com/lunatic92i/obsidian-nexus/ccr-24911bf7-8qz64g/install.sh | bash
```

Or `git clone -b ccr-24911bf7-8qz64g https://github.com/lunatic92i/obsidian-nexus.git && cd obsidian-nexus && ./install.sh`
(add `--demo` for the demonstration dataset). Needs Docker with Compose v2 and 6 GB of RAM. The script
generates every secret, a TLS certificate, starts the stack and prints the address and first password.
On Windows, run `windows/dist/ONX-Installer.exe` (needs Docker Desktop): it downloads, configures,
starts and manages the platform from a menu. Guide in French: `INSTALLATION.md`.

## What is in the repository

| Path | Content |
|---|---|
| `backend/` | FastAPI API (`onx/`), Dramatiq worker, 12 agents, tool gateway, tests |
| `frontend/` | React + TypeScript console, 24 pages |
| `infrastructure/` | Nginx edge config, database SQL, Kubernetes manifests (Kustomize) and Helm chart |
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

Sign in as `admin` with the bootstrap password. The API refuses every other request until that
password is changed, and the console opens the change form first.

## Full stack (Docker Compose)

```sh
cp .env.example .env          # set every secret
./scripts/gen-certs.sh        # self-signed TLS, or place real certificates in infrastructure/nginx/certs
docker compose up -d --build
docker compose exec -T postgres psql -U onx -d onx < infrastructure/database/harden.sql
```

Open `https://localhost`. Details, hardening and the tool sandbox are in
`documentation/03-installation.md`. Production checklist, metrics and logs, measured capacity,
backup and restore: `documentation/04-operations.md`. That guide also covers:
* monitoring and alerting with `docker-compose.monitoring.yml`;
* continuous PostgreSQL backup with point-in-time recovery (`scripts/pitr-restore.sh`);
* high availability on Kubernetes with the Helm chart.

## Security model (summary)

* Sign-in with scrypt password hashes, TOTP MFA, short JWT access tokens, rotating refresh tokens,
  revocable sessions, login and API rate limits. Optional single sign-on with OpenID Connect or
  SAML 2.0.
* Organisations: one deployment can serve several, each confined to its own records, jobs, live
  events, connectors and settings.
* RBAC with `module:verb` permissions on every endpoint. Agents run with the intersection of their
  own permissions and those of the user who launched them, so they cannot exceed that user.
* Offensive actions (tool execution, pentest steps) require an active engagement whose scope and
  rules of engagement cover every target, and a lab or authorized environment. High-impact actions
  wait for approval by a second person. A global kill switch refuses new tool runs and stops agents, missions and
  workflows at their next step.
* Tools run from typed argument schemas with no shell, in disposable containers (Docker or
  Kubernetes Jobs) with resource limits and a timeout. Every command line and result is recorded.
  HexStrike and PentAGI can execute authorised runs, after the same checks.
* The audit log is hash-chained and verifiable (`GET /api/audit/verify`). Evidence is write-once
  with a chain of custody.
* Connector secrets are encrypted at rest (Fernet) and never returned by the API.

## Demonstration data

`ONX_LOAD_DEMO_DATA=true` loads a synthetic dataset (RFC 5737 addresses, RFC 2606 domains). Every
demo record has `is_demo = true` and the console shows a DEMO marker on it. Demo data never
represents real attacks. Keep it disabled in production.

## Tests

```sh
cd backend && pip install -r requirements-dev.txt
ruff check . && python -m pytest tests -q
# optional: the same suite on PostgreSQL and Redis
ONX_TEST_DATABASE_URL=postgresql+psycopg2://onx:pw@localhost/onx_test \
ONX_TEST_MIGRATIONS_PG_URL=postgresql+psycopg2://onx:pw@localhost/onx_migrations \
ONX_TEST_REDIS_URL=redis://localhost:6379/0 python -m pytest tests -q

cd frontend && npm ci && npm run build     # type check and production build
npm test                                    # Vitest: component and client tests (jsdom)
npm run e2e                                 # Playwright: starts a throwaway API and the built console
```

`.github/workflows/ci.yml` runs all of this, builds both images, validates the Compose files and the
Kubernetes manifests.

## Language models

Optional and pluggable: `none` (deterministic analytics only), `openai_compatible` (any
OpenAI-compatible endpoint, including local servers such as vLLM, LM Studio and LocalAI),
`anthropic`, `ollama`. Model output is always labelled and kept apart from observed facts.
