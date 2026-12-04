# PROJECT_STATUS

Last update: 2026-12-03. Version 1.0.0.

## Components done

**NEXUS CORE** (`backend/onx/core`, `backend/onx/api`)
* Authentication: scrypt hashes, password policy, TOTP MFA, JWT access tokens and rotating refresh
  tokens, revocable sessions. Initial and reset passwords must be changed: until then the API answers
  only the /auth endpoints, the WebSocket refuses the connection and the console shows the change form.
* Single sign-on with OpenID Connect (authorization code flow with PKCE): ID token checked against
  the provider's keys (signature, issuer, audience, expiry, nonce, asymmetric algorithms only); role
  mapped from a claim at each sign-in; accounts linked by provider subject, never by e-mail; optional
  MFA requirement through the `amr` claim. SSO accounts have no local password.
* RBAC: `module:verb` permissions, 6 roles, per-user extra permissions, enforced on every endpoint.
* Login and API rate limits; Pydantic validation on every input.
* Hash-chained audit log with verification endpoint; append-only triggers for PostgreSQL (`harden.sql`).
* Engagements: scope, out-of-scope, allowed tools, max impact, time window, written authorization
  reference. Approval by a second person is required before activation.
* Approvals queue for high-impact actions; global kill switch.
* Job queue (inline or Dramatiq on Redis), Fernet-encrypted connector secrets, local or S3 write-once
  storage, event retention purge.
* Live events: published through Redis by API and worker processes, relayed by each API process to its
  WebSocket clients, filtered per topic by the subscriber's permissions.
* Schema migrations with Alembic, applied at start under a PostgreSQL advisory lock; databases from
  the earlier `create_all` bootstrap are stamped at the baseline.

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
  A run is marked succeeded only when the tool exits normally and its result can be read.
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
* `docker-compose.sandbox.yml` for tool execution; Kubernetes Kustomize base; Helm chart with optional
  PostgreSQL (CloudNativePG `Cluster`) and Redis, render-time value checks and NetworkPolicies.
* Production operation: `ONX_ENV=production` refuses lab settings at start (`python -m onx.manage
  check-config` lists them); JSON request logs with request ids shared with the edge proxy;
  `/api/ready`; Prometheus metrics behind a token; admission control; maintenance under an advisory
  lock across replicas; dependencies locked with hashes; backup and restore scripts with a tested
  restore; k6 load test. See `documentation/04-operations.md`.
* Monitoring and alerting (`docker-compose.monitoring.yml`): Prometheus, Alertmanager, Grafana with a
  provisioned dashboard, PostgreSQL, Redis and host exporters. 23 alert rules unit-tested with promtool,
  delivered to a webhook. API metrics now include dependency status, refused sign-ins, the emergency
  stop and the age of the last backup.
* Continuous PostgreSQL backup: WAL archiving every 60 s at most, daily base backups, off-site copy to
  an S3 bucket, `scripts/pitr-restore.sh` for point-in-time recovery; scheduled complete backups with
  systemd.
* Kubernetes high availability in the Helm chart: 3 CloudNativePG instances with anti-affinity and
  optional synchronous replication, continuous backup through the Barman Cloud plugin,
  PodDisruptionBudgets, topology spread, API autoscaling, ServiceMonitor, PodMonitor and
  PrometheusRule.
* Docs: README, research matrix, architecture, installation guide, operations guide.
* CI (`.github/workflows/ci.yml`): ruff, backend tests on SQLite then on PostgreSQL and Redis
  (installed from the hashed lock), pip-audit, npm audit, frontend build, Vitest component tests,
  Playwright end-to-end tests, image builds with a Trivy gate and a check of the console's MIME
  types, Compose, Kustomize and Helm validation.

## In progress / partial

| Item | State |
|---|---|
| Cortex, Mimecast, Cisco FMC connectors | Partial: main calls only (see each adapter's `docs`) |
| Forcepoint, Varonis | Ingest only (syslog/CEF), no API polling |
| HexStrike AI, PentAGI connectors | Partial: connection test only; ONX runs its own tools through its gateway, and tasks are not yet delegated to these servers |
| CAIRN (Cisco Talos) | Planned: no public API is available, so the connector is an extension point and is shown as "not available" |
| Kubernetes | Helm chart (high availability, continuous backup, monitoring) and Kustomize base validated, not installed on a cluster; no failover test yet; the internal Redis is a single pod; the tool sandbox is not supported on Kubernetes |

## To develop next

1. Test the connectors against real tenants or vendor sandboxes. They follow the vendors' public API
   documentation but have only been tested with mocked responses.
2. SAML single sign-on, and per-tenant isolation (one deployment serving several organisations).
3. Install the Helm chart on a real cluster with the CloudNativePG operator and the Barman Cloud
   plugin, then test a failover and a point-in-time recovery there.
4. Point the off-site copy (`ONX_PITR_S3_*`) at a bucket in another site or provider, with
   retention set on the bucket. The disaster recovery procedure has been tested against a stand-in.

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
* The forced change of initial passwords was not enforced (only a note in Settings). Now enforced by
  the API, the WebSocket and the console; reusing the current password is refused.
* The WebSocket sent every topic to every signed-in user, and events published by workers never
  reached the console. Fixed with permission filtering and the Redis relay.
* `IP:port` targets (sslscan) were refused because the address was handled as a host name.
* nuclei, httpx and subfinder write their configuration under `/root/.config`, and amass under
  `/.config`; the read-only sandbox made them fail. They now get a tmpfs there.
* nuclei had no templates in the sandbox and cannot download them from the scan network. Templates
  are now installed in a volume by `scripts/update-nuclei-templates.sh` and mounted read-only.
* subfinder and amass need Internet egress, which the scan network does not have. They now use a
  separate recon network (`ONX_SANDBOX_RECON_NETWORK`).
* The subdomain parser dropped every amass result: amass prints `name (FQDN) --> ...` lines and the
  parser ignored lines with spaces. It now reads that format and keeps hosts outside the target domain
  (name servers, for example) apart from subdomains.
* ZAP could not run under the read-only sandbox and its crash was recorded as a success. ZAP now gets
  a writable tmpfs home, 2 GB of memory and a report directory it can write; runs without a readable
  result are failures.
* Ruff flagged real issues after an explicit rule set was configured: an exception swallowed in the
  rate limiter (now logged) and unused query columns. While fixing lint, one edit hid the sandbox
  resource limits; the sandbox command test caught it before commit.
* The audit tamper test assumed the database allows updates; it now accepts the trigger refusal.
* The development secret key is random at each start when `ONX_SECRET_KEY` is unset, so sessions
  end on restart (by design).
* A k3s cluster run in Docker here could not start any pod (the container runtime cannot create
  nested containers in this environment), so the Helm chart was validated statically only.
* The attack surface labelled PostgreSQL services as "mysql" (a wrong service alias). Fixed, with a
  PostgreSQL task of its own.
* The threat map shows only events with coordinates unless a GeoLite2 database is configured.

### Production readiness work

* **API stall under load.** At 50 requests per second every request timed out. Async endpoints
  (event ingestion, uploads) made blocking database calls on the event loop, while the pooled
  connections were held by requests waiting for that loop. Fixed, and a test refuses an async
  endpoint with a database session.
* **Collapse past capacity.** Threads waiting for a connection starved the requests that held one,
  and throughput fell to a few requests per second, health checks included. Admission control now
  queues requests without a thread and answers 503 after a bounded wait.
* **Duplicate maintenance.** Every API replica ran the maintenance cycle (the Helm default is two
  replicas) and could start one workflow twice for an alert. It now takes a PostgreSQL advisory
  lock.
* **`X-Forwarded-For` trusted from any address.** It was used for audit and rate limits. It is now
  trusted only from the proxy network, and the edge overwrites it.
* **Map broken in production containers.** The console image served `.mjs` files as
  `application/octet-stream`, so browsers refused the threat map's worker. The tests used Vite's
  server and missed it. Fixed, with a CI check on the real image. Russia's polygon also drew a line
  across the map.
* **SSRF through intel feeds.** A user with `intel:write` could make the server fetch internal
  addresses (database, Redis, OpenSearch, cloud metadata) as a feed. Fixed; feeds are also read in
  chunks up to the size limit.
* **CSV formula injection.** CSV exports carried cells that spreadsheets run as formulas
  (`=`, `+`, `-`, `@`) straight from log fields. Fixed.
* **Silent upload truncation.** Uploaded tool output over 30 MiB was cut without notice, which
  loses findings. It is now refused.
* **Errors found by the authenticated ZAP scan.** The scan produced 1,255 server errors (500).
  Causes: references to records that do not exist, values longer than their column, NUL
  characters in parameters. These now answer 409, 422 or 400. The first scan had run without
  authentication, because it called the logout endpoint with its own token; the authenticated
  runs exclude the session endpoints.
* **OpenSearch mirror.** Bulk responses with item errors were treated as success, and the
  retention purge left expired events in the mirror. Both fixed. `python -m onx.manage
  reindex-events` rebuilds the mirror.
* **Audit chain forks under load.** The audit log read the last hash and appended without a lock,
  so concurrent requests forked the chain: 178 forks in 5,480 entries after the load test and the ZAP
  scan, which made the verification report tampering. Found during the point-in-time recovery drill.
  Fixed with a PostgreSQL transaction lock around each append.
* **Backup gap.** The first backup script copied no evidence: `mc mirror` could not write and
  still reported success. The script now runs it with the right user and compares object counts.
* **Vulnerable images.**
  * The API image's Docker CLI (Go 1.22 standard library, 26 findings) is replaced by Docker 29.
  * OpenSearch 2.17.1 (485 findings) is replaced by 2.19.8.
  * The unprivileged nginx variant lagged on nginx security releases; the console image is now
    based on the official image, run unprivileged.
  * Third-party Alpine images are rebuilt with security updates.

### Console review (from screenshots)

* Status chips stretched or wrapped in narrow columns; they now keep their size on one line.
* Daily charts showed a single point when only one day had data; days without data are now shown
  as zero, over at least seven days.
* The severity donut listed levels in arbitrary order; it now follows critical, high, medium, low, info.
* The country chart skipped some labels; all are shown.
* The pentest scope panel showed "open to open" for an engagement without dates and an empty
  signatory; it now reads "no time limit" and "not recorded" (highlighted).
* Detection, Automation, Pentest and Autonomous pages opened on an empty panel; they now open the
  first item.
* Bundled detection rules showed "untested"; each one is now tested against the labelled lab dataset
  at install, and its precision and recall are stored (all eight pass at 1.0).

## Tests performed

| Test | Result |
|---|---|
| Lint (`ruff check`, rules E, F, W, I, B, UP, S, SIM, RUF, PIE, PERF) | Clean |
| Backend suite, SQLite | 119 passed, 1 skipped (needs Redis) |
| Backend suite on PostgreSQL 16 | 120 passed, 1 skipped (needs Redis) |
| Route authorization | 152 routes: only the 6 sign-in routes are anonymous, every other route names a permission; no async route takes a database session |
| Dependency audit | `pip-audit` on the hashed lock (49 packages) and `npm audit --omit=dev`: no known vulnerability |
| Image scan (Trivy, high and critical with a fix) | API and console images: none. Rebuilt PostgreSQL, Redis and nginx images: none in the OS packages; PostgreSQL's `gosu` binary has Go standard library findings until upstream rebuilds it |
| Load test (k6, Compose stack in production mode, one 4-vCPU host) | 50 reads/s + 1,000 events/s for 2 min: 0 errors, p95 96 ms (reads) and 136 ms (200-event batches). Past capacity (up to 8x): 0 errors, latency bounded by admission control. One API process: about 76 req/s; two replicas: about 112 req/s |
| Backup and restore | 472,600 events and evidence in object storage. All volumes were deleted, then the backup was restored into a fresh stack in 46 s. Row counts were identical, the evidence SHA-256 matched, a connector secret still decrypted and full-text search worked after reindexing |
| Alerting drills (Compose, monitoring overlay, local webhook receiver) | Redis stopped: RedisDown notified after 1 min 54 s, OnxDependencyDown after 2 min 50 s, both resolved after restart. Worker stopped with a queued job: OnxWorkerStalled notified at 15 min (10 min threshold + 5 min). Emergency stop and a host disk at 12 % free notified. Grafana dashboard showed every panel with data |
| Alert rules | `promtool test rules`: API down, worker stalled, one replica losing Redis, error rate, backup age, base backup failure, WAL archiving failures, no backup ever recorded |
| Point-in-time recovery | 472,600 events deleted on purpose, then `pitr-restore.sh` to 3 seconds before: all events back in PostgreSQL and OpenSearch, the later marker row absent, 69 s, new time line with an immediate base backup |
| Loss of the host (Compose) | Complete backup and database archive copied to a separate MinIO; all volumes and local backups deleted; fresh stack; `disaster-recover.sh` from the off-site bucket alone in 115 s: 472,737 events (50 more than the dump, from the WAL archive), audit log, users, evidence records and marker rows identical; evidence SHA-256 matched; old admin password and connector secret worked. Data loss window measured at 1 to 4 minutes |
| Audit chain under concurrency | 8 threads x 10 appends on PostgreSQL: one chain (the test fails without the fix). Lab: 300 concurrent ingest requests through the proxy, 88 new entries, no fork |
| Helm chart, high availability values | Autoscaling, synchronous replication, Barman Cloud backup and monitoring on: 26 resources valid under kubeconform strict, including ObjectStore, ScheduledBackup, ServiceMonitor, PodMonitor and PrometheusRule; inconsistent values refused |
| Production start-up checks | Placeholder keys, a non-Fernet key, SQLite and demo data were all reported at once and the API refused to start |
| OWASP ZAP, own lab instance in production mode | API scan (OpenAPI, authenticated, active), final run: 0 failures, 0 server errors in about 33,000 requests, 68 routes reached; 1 warning by design (client IPs in the audit log). Console baseline through the edge proxy: 0 failures, 4 accepted warnings |
| GitHub Actions (run 47311151737, commit 8a03e29) | All 4 jobs passed, including the new pip-audit, npm audit, Trivy and MIME type checks |
| Content Security Policy | `connect-src 'self'`: eight pages, including the threat map, ran behind the production proxy with no console errors |
| Same suite with `harden.sql` (append-only triggers) | Passed; the database itself refuses audit tampering |
| Migrations | Models and migrations in sync on SQLite and PostgreSQL; downgrade and upgrade; a Compose database created before migrations was stamped at 0001 with its data kept |
| Live events | A publisher in another process reaches WebSocket subscribers through Redis; a viewer receives only the topics its role allows |
| Vitest (jsdom), 23 tests | Single sign-on return page (session stored, tokens removed from the address bar, no redirect off the site), API client (token refresh shared by parallel requests, sign-out when refresh is refused, no refresh on failed login, error messages), live channel (no reconnection on 4403, backoff otherwise), route guard, chart day filling, severity order, chips. Checked to fail when the 4403 rule or the severity order is broken |
| OIDC, simulated provider (9 tests) | Account created with the mapped role; most privileged role wins; role change revokes earlier sessions; unmapped users refused; an identity claiming an existing local e-mail refused; token signed by another key, issued to another client or using HS256 refused; state mismatch and missing state cookie refused; provider error and MFA requirement; `next` cannot leave the console; PKCE verifier checked by the provider |
| OIDC with Dex 2.41 and the built console (Playwright) | A directory user in the mapped group signed in as analyst, with no tokens left in the address bar, and was refused `/api/users`; a user without a mapped group was returned to the sign-in page with the reason; the administrator saw the account marked SSO with its role locked |
| Migrations | 0002 (authentication source) applied on SQLite and PostgreSQL; a database at the baseline without migration history keeps its rows and gets the new columns |
| Helm chart | `helm lint`; rendering with default values, with all services external and with a lab Secret; invalid values refused; 40 rendered resources valid under kubeconform strict, including the CloudNativePG `Cluster` schema; the generated `ONX_SECRETS_KEY` accepted by Fernet |
| Playwright end to end (production build) | Forced password change, 23 pages with their headings and no console or server errors, threat map canvas and DEMO label |
| Dramatiq worker on Redis | Missions run by the worker; with the worker stopped, a job stays queued, then completes on restart |
| Reports on PostgreSQL | 8 types x 5 formats = 40 exports, all valid files |
| `docker build` of both images | Success |
| Full Compose stack behind Nginx TLS | All services healthy; HSTS, CSP and frame headers present; HTTP redirects to HTTPS |
| Compose end to end | Login and password change, event ingest with Sigma alert, search through OpenSearch, evidence in MinIO (COMPLIANCE lock confirmed), mission on the worker, 5 report formats, audit chain valid, WebSocket through Nginx |
| Sandbox end to end | Self-approval refused (403), activation before approval refused (409), out-of-scope target refused, injection characters refused, tool outside the engagement refused, nmap found the lab port, sslscan reported the lab TLS versions, ZAP baseline produced 6 findings stored as "to_verify" on the engagement |
| Sandbox, other tools | Through the API and the Docker sandbox on an isolated network: httpx identified the lab nginx; nuclei ran 14,620 templates in 316 s and its 15 findings (info) were stored as "to_verify". With the sandbox command and Internet egress (here through a proxy): subfinder returned 25,518 names for example.com, amass returned example.com and www.example.com |
| Kubernetes | `kubectl kustomize` renders 10 resources; kubeconform strict passes for Kubernetes 1.31 |
| GitHub Actions (run 47208910411, commit c10288d) | All 4 jobs passed: backend, frontend with end-to-end tests, images, Kubernetes |
| Frontend | `tsc -b` and `vite build` clean; Playwright smoke test of the 23 pages with no console errors |

Not tested: real third-party connectors, the language model providers against live endpoints, and
deployment to a Kubernetes cluster. subfinder and amass were not run through the API here, because
the only egress from this environment is a proxy that the sandbox does not configure; their commands
were run directly with the proxy added.

## Dependencies

* Runtime: Python 3.11+ (image uses 3.12) and Node.js 20+ (image uses 22).
* Data: PostgreSQL 16, Redis 7, OpenSearch 2.19, S3 with object lock (MinIO).
* Edge: Nginx 1.30.
* Python: FastAPI, Pydantic 2, SQLAlchemy 2, Alembic, psycopg2, PyJWT, cryptography, Dramatiq, redis, httpx,
  reportlab, python-docx, PyYAML. Optional: boto3 (S3), geoip2, yara-python.
* Frontend: React 18, React Router 7, TypeScript, Vite, Tailwind, Framer Motion, Recharts, React
  Flow, MapLibre, Lucide. Tests: Vitest 5 with Testing Library and jsdom, Playwright 1.63.
* Tool images (pulled on demand): instrumentisto/nmap, projectdiscovery/nuclei,
  projectdiscovery/httpx, projectdiscovery/subfinder, caffix/amass, shamelesscookie/sslscan,
  ghcr.io/zaproxy/zaproxy.
