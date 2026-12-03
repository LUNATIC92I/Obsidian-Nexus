# PROJECT_STATUS

Last update: 2026-12-03. Version 1.0.0.

## Components done

**NEXUS CORE** (`backend/onx/core`, `backend/onx/api`)
* Authentication: scrypt hashes, password policy, TOTP MFA, JWT access tokens and rotating refresh
  tokens, revocable sessions, forced change of the bootstrap password.
* RBAC: `module:verb` permissions, 6 roles, per-user extra permissions, enforced on every endpoint.
* Login and API rate limits; Pydantic validation on every input.
* Hash-chained audit log with verification endpoint; append-only triggers for PostgreSQL (`harden.sql`).
* Engagements: scope, out-of-scope, allowed tools, max impact, time window, written authorization
  reference. Approval by a second person is required before activation.
* Approvals queue for high-impact actions; global kill switch.
* Job queue (inline or Dramatiq on Redis), WebSocket event hub, Fernet-encrypted connector secrets,
  local or S3 write-once storage, event retention purge.

**Modules**
* Intelligence: IOC analysis and enrichment, STIX 2.1 import and export, MISP and TAXII clients,
  feeds, sightings, GeoIP.
* SOC: ingestion with 8 formats (ONX, Sysmon, Windows, Defender, Sentinel, CloudTrail, Zeek, CEF),
  normalization, Sigma detection on ingest, alerts, incidents, cases, OpenSearch mirror.
* Detection engineering: Sigma evaluation, Sigma to KQL, ATT&CK coverage matrix, rule testing against
  a labelled lab dataset (8 library rules pass with explicit ground truth).
* Threat hunting: hypotheses, queries, analytics.
* Vulnerability management: CVE (NVD), KEV, EPSS, prioritization, remediation tracking.
* Pentest assistant: engagement-bound attack tree (PTT), findings, tool parsers.
* Tool orchestration: nmap, nuclei, httpx, subfinder, amass, sslscan, ZAP baseline from typed
  schemas, with no shell. Runs in a Docker sandbox, after scope checks and approval by impact level.
* Forensics and malware: evidence intake with SHA-256 and chain of custody, static analysis, optional YARA.
* Agents: 11 agents whose permissions are intersected with the launching user's. Mission
  orchestrator with assisted, supervised and autonomous modes, facts versus hypotheses, token budget.
* Automation: React Flow workflow editor and execution engine with approval steps.
* Reports: 8 types (SOC daily, threat hunting, threat intel, vulnerability assessment, pentest,
  incident response, forensics, executive) in PDF, DOCX, CSV, JSON and HTML.
* Integrations: 25 connectors with an explicit implementation level: 17 implemented, 5 partial,
  2 ingest only, 1 planned. See "Problems and limits" below.
* LLM: `none`, `openai_compatible` (also covers local servers), `anthropic`, `ollama`.

**Frontend** (`frontend/`): 23 pages, all wired to the API.
* Login with the MFA challenge.
* Overview, Command Center, Threat Intel, Threat Map (MapLibre), SOC Operations, Incidents, Hunting.
* Agent Center, Autonomous missions, Pentest, Vulnerabilities, Network, Cloud, Forensics, Malware.
* Detection, Automation, Reports, Integrations, Tools, Users, Audit, Settings.
* Live WebSocket feed, approvals badge and kill-switch banner.

**Infrastructure**
* Dockerfiles: the API and worker image runs as non-root and includes the Docker CLI for the sandbox;
  the frontend uses unprivileged nginx.
* `docker-compose.yml` with PostgreSQL, Redis, OpenSearch, MinIO with object lock, API, worker,
  frontend and an Nginx TLS edge. Containers are read-only with dropped capabilities, and the
  backend network is internal.
* `docker-compose.sandbox.yml` for tool execution; Kubernetes Kustomize base.
* Docs: README, research matrix, architecture, installation guide.

## In progress / partial

| Item | State |
|---|---|
| Cortex, Mimecast, Cisco FMC connectors | Partial: main calls only (see each adapter's `docs`) |
| Forcepoint, Varonis | Ingest only (syslog/CEF), no API polling |
| HexStrike AI, PentAGI connectors | Partial: connection test only; ONX runs its own tools through its gateway, and tasks are not yet delegated to these servers |
| CAIRN (Cisco Talos) | Planned: no public API is available, so the connector is an extension point and is shown as "not available" |
| Kubernetes | Manifests validated, not applied to a cluster; the tool sandbox is not supported on Kubernetes |

## To develop next

1. Test the connectors against real tenants or vendor sandboxes. They follow the vendors' public API
   documentation but have only been tested with mocked responses.
2. Run the tools other than nmap end to end in the sandbox (nuclei, httpx, subfinder, amass,
   sslscan, ZAP).
3. Database migrations (Alembic). The schema is currently created with `create_all`.
4. OIDC/SAML single sign-on; per-tenant isolation.
5. Frontend unit tests (Vitest) and a Playwright suite in CI.
6. Helm chart or operators for the data services on Kubernetes.

## Problems encountered and limits

* MinIO stopped publishing community images in October 2025. The compose file uses
  `cgr.dev/chainguard/minio`. Pin a digest, or use another S3 service with object lock.
* OpenSearch needs `vm.max_map_count=262144` and the `nofile` ulimit. The `memlock` ulimit was
  removed because memory lock is not enabled and some runtimes refuse it.
* The worker inherited the API's HTTP health check; it is now disabled for the worker.
* The image did not contain the Docker CLI, so `ONX_SANDBOX=docker` could not work. Fixed.
* Tool containers ran on Docker's default bridge and could not reach scan targets. Fixed with
  `ONX_SANDBOX_NETWORK`.
* The nmap builder sent both `--top-ports` and `-p`; explicit ports now replace the top-ports list.
* The audit tamper test assumed the database allows updates; it now accepts the trigger refusal.
* The development secret key is random at each start when `ONX_SECRET_KEY` is unset, so sessions
  end on restart (by design).
* The threat map shows only events with coordinates unless a GeoLite2 database is configured.

## Tests performed

| Test | Result |
|---|---|
| Backend suite (`pytest`), SQLite | 59 passed |
| Backend suite on PostgreSQL 16 with `harden.sql` (append-only triggers) | 59 passed; the database itself refuses audit tampering |
| Dramatiq worker on Redis | Missions run by the worker; with the worker stopped, a job stays queued, then completes on restart |
| Reports on PostgreSQL | 8 types x 5 formats = 40 exports, all valid files |
| `docker build` of both images | Success |
| Full Compose stack behind Nginx TLS | All services healthy; HSTS, CSP and frame headers present; HTTP redirects to HTTPS |
| Compose end to end | Login and password change, event ingest with Sigma alert, search through OpenSearch, evidence in MinIO (COMPLIANCE lock confirmed), mission on the worker, 5 report formats, audit chain valid, WebSocket through Nginx |
| Sandbox end to end | Self-approval refused (403), activation before approval refused (409), out-of-scope target refused, injection characters refused, nmap in a container on `onx-scan` found the lab port |
| Kubernetes | `kubectl kustomize` renders 10 resources; kubeconform strict passes for Kubernetes 1.31 |
| Frontend | `tsc -b` and `vite build` clean; Playwright smoke test of the 23 pages with no console errors |

Not tested: real third-party connectors, the language model providers against live endpoints, the
tools other than nmap, and deployment to a Kubernetes cluster.

## Dependencies

* Runtime: Python 3.11+ (image uses 3.12) and Node.js 20+ (image uses 22).
* Data: PostgreSQL 16, Redis 7, OpenSearch 2.17, S3 with object lock (MinIO).
* Edge: Nginx 1.27.
* Python: FastAPI, Pydantic 2, SQLAlchemy 2, psycopg2, PyJWT, cryptography, Dramatiq, redis, httpx,
  reportlab, python-docx, PyYAML. Optional: boto3 (S3), geoip2, yara-python.
* Frontend: React 18, TypeScript, Vite, Tailwind, Framer Motion, Recharts, React Flow, MapLibre,
  Lucide.
* Tool images (pulled on demand): instrumentisto/nmap, projectdiscovery/nuclei,
  projectdiscovery/httpx, projectdiscovery/subfinder, caffix/amass, shamelesscookie/sslscan,
  ghcr.io/zaproxy/zaproxy.
