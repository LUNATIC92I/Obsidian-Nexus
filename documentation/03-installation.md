# Installation guide

Three ways to run ONX:

1. Development: SQLite, inline jobs, no containers.
2. Docker Compose: the full stack on one host.
3. Kubernetes: manifests in `infrastructure/kubernetes`, with external data services.

## 1. Development

Requirements: Python 3.11 or later, Node.js 20 or later.

```sh
cd backend
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
export ONX_SECRET_KEY="$(python -c 'import secrets;print(secrets.token_urlsafe(48))')"
export ONX_BOOTSTRAP_ADMIN_PASSWORD='Choose-A-Strong-Passw0rd!'
export ONX_LOAD_DEMO_DATA=true      # synthetic, DEMO-flagged dataset
export ONX_SANDBOX=disabled         # tools refused until a sandbox is configured
uvicorn onx.main:app --port 8000
```

In another shell:

```sh
cd frontend && npm install && npm run dev     # http://localhost:5173
```

Notes:

* Without `ONX_SECRET_KEY`, development mode generates a random key at each start, so every session
  is invalidated when the API restarts.
* `ONX_SECRETS_KEY` (Fernet) is required before you save connector credentials.
* The WebSocket feed needs the `websockets` package, which `uvicorn[standard]` installs.

## 2. Docker Compose

The quickest way is `./install.sh` (add `--demo` for the demonstration dataset): it runs every step
below, generates the secrets and prints the address and first password. See `INSTALLATION.md`. The
manual steps follow.

Requirements: Docker Engine 24 or later with Compose v2, 6 GB RAM (OpenSearch takes 1 GB of heap),
and `vm.max_map_count=262144` on the host for OpenSearch:

```sh
sudo sysctl -w vm.max_map_count=262144
```

Steps:

```sh
cp .env.example .env
# Fill in every "change-me" value. Generate keys with:
python3 -c "import secrets; print(secrets.token_urlsafe(48))"                               # ONX_SECRET_KEY
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # ONX_SECRETS_KEY

./scripts/gen-certs.sh onx.example.internal   # or copy onx.crt / onx.key into infrastructure/nginx/certs
docker compose up -d --build
docker compose ps                             # wait until api is healthy

# Append-only triggers on the audit log and chain of custody (run once, after the first API start)
docker compose exec -T postgres psql -U onx -d onx < infrastructure/database/harden.sql
```

If `ONX_BOOTSTRAP_ADMIN_PASSWORD` was empty, read the generated password once with
`docker compose logs api | grep -i "initial admin password"`. The administrator must change it and should enable MFA
under Settings.

### Services

| Service | Role | Exposed |
|---|---|---|
| nginx | TLS edge, security headers, CSP, login rate limit, WebSocket proxy | 80, 443 |
| frontend | Static console (nginx, port 8080) | edge network only |
| api | FastAPI | edge and backend networks |
| worker | Dramatiq worker (agents, missions, tools, reports, connector polling, retention) | backend only |
| postgres | State | backend only |
| redis | Queue and rate limits (password protected) | backend only |
| opensearch | Event search (`ONX_EVENT_STORE=opensearch`) | backend only |
| minio + minio-init | S3 storage for evidence and reports, bucket with object lock | backend only |

MinIO stopped publishing community images in October 2025. The compose file uses Chainguard's free
rebuild (`cgr.dev/chainguard/minio`); pin a digest for production, or point `ONX_S3_ENDPOINT` at
another S3-compatible service that supports object lock.

The `backend` network is internal: data services cannot reach the internet and are not published.
Application containers run read-only, as a non-root user, with every capability dropped.

### Tool sandbox (optional)

Security tools (nmap, nuclei, httpx, subfinder, amass, sslscan, ZAP baseline) stay disabled until you
choose a sandbox. Each run still requires an active engagement whose scope covers the target, and
approval when the tool's impact is high.

```sh
# in .env: ONX_SANDBOX=docker and DOCKER_GID=$(getent group docker | cut -d: -f3)
sudo mkdir -p /var/lib/onx-tools && sudo chown 10001 /var/lib/onx-tools
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml up -d
```

Tool containers join the `onx-scan` network (`ONX_SANDBOX_NETWORK`). Attach lab targets to it
(`docker run --network onx-scan ...`), or replace it with a network that routes only to the segment
you are authorized to test. Without `ONX_SANDBOX_NETWORK`, tools use Docker's default bridge.

Passive recon tools (subfinder, amass) never contact the target: they query certificate logs, DNS
and other public sources, so they need Internet egress. They join `onx-recon`
(`ONX_SANDBOX_RECON_NETWORK`), and fall back to `ONX_SANDBOX_NETWORK` when it is unset. On an isolated
scan network they return no results.

nuclei does not download templates during a scan. Install them once in the `onx-nuclei-templates`
volume, which scans mount read-only, and rerun the script to update them:

```sh
scripts/update-nuclei-templates.sh          # nuclei's updater
scripts/update-nuclei-templates.sh --git    # or a shallow clone of the templates repository
```

A run of the full template set against one web server took about five minutes with one CPU. Raise
`ONX_TOOL_TIMEOUT` (600 seconds by default) for larger targets, or restrict the run with `tags`.

This gives the worker the host Docker socket, which is equivalent to root on that host. Use it only on
a dedicated scanning host or a lab, preferably with rootless Docker. Tool containers run with
`--rm`, a read-only root filesystem, all capabilities dropped, and CPU, memory and process limits.
They use the upstream images listed in `backend/onx/tools/registry.py`; pull them in advance on
air-gapped hosts. `ONX_SANDBOX=local` runs installed binaries directly and is meant for disposable
lab machines only.

### Single sign-on (optional)

OpenID Connect providers (Microsoft Entra ID, Okta, Keycloak, Google Workspace, Dex and others) can
sign users in, with the authorization code flow and PKCE. Register a confidential client whose
redirect URI is `https://<host>/api/auth/oidc/callback`, then set in `.env`:

```sh
ONX_OIDC_ISSUER=https://login.example.org/realms/soc
ONX_OIDC_CLIENT_ID=onx
ONX_OIDC_CLIENT_SECRET=...
ONX_OIDC_REDIRECT_URI=https://onx.example.org/api/auth/oidc/callback
ONX_OIDC_ROLE_CLAIM=groups                 # Keycloak realm roles: realm_access.roles
ONX_OIDC_ROLE_MAP={"soc-admins": "admin", "soc-analysts": "analyst", "auditors": "auditor"}
```

The sign-in page then offers "Sign in with ..." next to the local form. How accounts are handled:

* The first sign-in creates the account, linked to the provider's subject identifier. It is never
  attached to an existing local account on the strength of an e-mail claim: if a local account
  uses the same address, the sign-in is refused until an administrator renames or removes it.
* The role comes from the mapped claim at each sign-in; with several matches the most privileged
  wins. Users with no mapped value are refused unless `ONX_OIDC_DEFAULT_ROLE` is set. A role change
  ends the user's other sessions.
* These accounts have no local password; local sign-in, password changes and TOTP set-up are refused
  for them, and administrators cannot change their role in the console.
* `ONX_OIDC_REQUIRE_MFA=true` refuses ID tokens whose `amr` claim does not report multi-factor
  authentication. Check that your provider sends `amr` before enabling it.
* Keep at least one local administrator for the case where the provider is unavailable.

**SAML 2.0.** Identity providers that speak SAML (ADFS, Entra ID, Okta, Keycloak, Shibboleth) sign
users in with SP-initiated SSO: HTTP-Redirect request, HTTP-POST response. Register ONX with its
metadata (`https://<host>/api/auth/saml/metadata`), then set:

```sh
ONX_SAML_ACS_URL=https://onx.example.org/api/auth/saml/acs
ONX_SAML_IDP_METADATA_URL=https://login.example.org/realms/soc/protocol/saml/descriptor
ONX_SAML_ROLE_ATTRIBUTE=groups
ONX_SAML_ROLE_MAP={"soc-admins": "admin", "soc-analysts": "analyst"}
# optional: encrypted assertions (the certificate is published in the metadata)
ONX_SAML_SP_KEY_FILE=/run/secrets/saml-sp.key
ONX_SAML_SP_CERT_FILE=/run/secrets/saml-sp.crt
```

The response or the assertion must be signed with the provider's certificate (from the metadata,
or `ONX_SAML_IDP_CERT`); only the signed part is read. Issuer, destination, recipient, audience,
validity window (2 minutes of clock skew), the request it answers and single use of each assertion
are checked. Encrypted assertions use RSA-OAEP with AES-GCM or AES-CBC; RSA 1.5 is refused. The
account rules are those of OpenID Connect above (subject link, mapped role at each sign-in, no local
password). `ONX_SAML_REQUIRE_MFA=true` requires one of the `ONX_SAML_MFA_CONTEXTS` authentication
contexts.

Accounts created by single sign-on (OIDC or SAML) join the organisation named by `ONX_SSO_TENANT`
(slug, default `platform`).

### Organisations (multi-tenant)

One deployment can serve several organisations. Every record (assets, events, alerts, cases,
indicators, connectors, settings, users, jobs, audit entries...) belongs to one organisation, and
each request, job and live event is confined to the caller's organisation. A record of another
organisation answers 404, as if it did not exist.

* The first organisation, `platform`, holds the existing data. Its administrators create and
  disable the others on the **Organisations** page (or `POST /api/tenants`). Creating one creates
  its first administrator with a one-time password.
* User names and e-mail addresses are unique across organisations: sign-in does not ask for the
  organisation.
* Disabling an organisation signs its users out and refuses their sign-in.
* Each organisation has its own connectors and credentials, settings, retention and emergency stop.
  The platform's emergency stop stops every organisation.
* The audit log is one hash chain for the deployment; each organisation sees only its own entries.
* Events indexed in OpenSearch before this version have no organisation field and are shown to the
  platform organisation only. `python -m onx.manage reindex-events --reset` rewrites the index with
  it.

### Language model (optional)

```
ONX_LLM_PROVIDER=ollama            ONX_LLM_BASE_URL=http://ollama:11434   ONX_LLM_MODEL=llama3.1
ONX_LLM_PROVIDER=openai_compatible ONX_LLM_BASE_URL=http://vllm:8000/v1   ONX_LLM_MODEL=<model>
ONX_LLM_PROVIDER=anthropic         ONX_LLM_API_KEY=...                    ONX_LLM_MODEL=<model>
```

With `none`, every feature works with deterministic analytics; only natural language summaries are
absent. A local model server must be reachable from the `backend` network: add it to that network
or put it behind an internal address.

### GeoIP (optional)

Mount a MaxMind `GeoLite2-City.mmdb` file into the api container, set `ONX_GEOIP_DB`, and install
`geoip2` in the image. Without it, the threat map shows only events that carry coordinates.

### Database schema and upgrades

The schema is managed with Alembic migrations (`backend/onx/migrations`). The API applies pending
migrations at start, under a PostgreSQL advisory lock so that several replicas can start together. A
database created by an earlier version without migration history is recognised and stamped at the
baseline revision. To run migrations as a separate step instead, set `ONX_AUTO_MIGRATE=false` (the
API then refuses to start on an outdated schema) and run:

```sh
docker compose run --rm api alembic upgrade head
```

After changing a model, create a revision with `alembic revision --autogenerate -m "..."` in
`backend/`; a test fails when models and migrations differ.

### Backups

`scripts/backup.sh <directory>` and `scripts/restore.sh <backup> --yes` (PostgreSQL dump, evidence
bucket, API data volume, checksums; OpenSearch is rebuilt from PostgreSQL on restore). Details, the
restore test and the production checklist are in [04-operations.md](04-operations.md).

## 3. Kubernetes

Two options:

* Helm chart `infrastructure/helm/obsidian-nexus`: application tier plus, if wanted, PostgreSQL
  through the CloudNativePG operator and Redis (single or with Sentinel). See its README for values
  and install steps.
* Kustomize base `infrastructure/kubernetes`, described below, for the application tier only.

`infrastructure/kubernetes` contains a Kustomize base for the application tier (api, worker,
frontend, ingress). PostgreSQL, Redis, OpenSearch and S3 are expected as managed services or
operators; set their addresses in `config.yaml` and the secrets in a Secret named `onx-secrets`
(see `secret.example.yaml`, never commit real values).

```sh
docker build -t registry.example.internal/onx-api:1.0.0 backend
docker build -t registry.example.internal/onx-frontend:1.0.0 frontend
# push both, adjust the images in kustomization.yaml, then:
kubectl apply -k infrastructure/kubernetes
```

Tool runs on Kubernetes: the Helm chart's `sandbox.mode: kubernetes` creates one Job per run
(see the chart README). The Kustomize base keeps the sandbox disabled; with it, run scans from a
dedicated Compose worker on a scanning host that shares the same database and Redis.

Redis high availability: the Helm chart's `redis.mode: sentinel`, or any Redis Sentinel deployment
through `ONX_REDIS_URL=redis+sentinel://:password@sentinel-1:26379,sentinel-2:26379/<master>/0`.

## Production checklist

* Real TLS certificates; `ONX_PUBLIC_URL` set to the public origin (used for CORS).
* `ONX_LOAD_DEMO_DATA=false`.
* MFA enabled for every administrator; bootstrap password changed.
* `harden.sql` applied; regular `GET /api/audit/verify` (Audit page).
* Event retention reviewed under Settings (default 90 days).
* Sandbox enabled only on hosts dedicated to authorized testing.
