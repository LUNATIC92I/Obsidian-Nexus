# 4. Running OBSIDIAN NEXUS in production

What to check before going live, how to observe the platform, how much it carries on the hardware
it was measured on, and how to back it up and restore it. Installation is in
[03-installation.md](03-installation.md).

## Before going live

1. **Settings.** `ONX_ENV=production` (the Compose and Helm default) refuses to start when a
   setting is only acceptable in a lab, and lists every problem at once:
   * `ONX_SECRET_KEY` missing, shorter than 32 characters, or a placeholder;
   * `ONX_SECRETS_KEY` missing or not a Fernet key;
   * SQLite as the database;
   * `*` in `ONX_CORS_ORIGINS`;
   * demonstration data (`ONX_LOAD_DEMO_DATA=true`): use `ONX_ENV=demo` for a demonstration stack;
   * `ONX_SANDBOX=local` (tools on the host without isolation);
   * a plain-http `ONX_OIDC_REDIRECT_URI`, `ONX_SAML_ACS_URL` or `ONX_SAML_IDP_METADATA_URL`;
   * an unknown `ONX_SANDBOX` mode;
   * S3 storage without credentials;
   * an `ONX_METRICS_TOKEN` shorter than 24 characters.

   Check a configuration without starting the API:
   `docker compose run --rm --no-deps api python -m onx.manage check-config`.
2. **Keys.** Keep `ONX_SECRETS_KEY` outside the deployment as well (password manager or vault).
   Stored connector credentials are encrypted with it, and a restore is useless without it.
3. **TLS.** Replace the self-signed certificate in `infrastructure/nginx/certs` with one issued
   for the public host name.
4. **Client addresses.** The audit log and the rate limits use the client address. The edge proxy
   replaces `X-Forwarded-For` with the address it saw. The API trusts that header only from
   `FORWARDED_ALLOW_IPS`: the edge network `ONX_EDGE_SUBNET` in Compose, `api.forwardedAllowIps`
   in Helm. With another load balancer in front of nginx, configure nginx's `real_ip` module for
   it.
5. **API documentation.** `/api/docs` and `/api/openapi.json` are off in production. Turn them
   on with `ONX_API_DOCS=true` only where the API surface may be shown.
6. **Feeds.** Threat intel feed URLs must resolve to public addresses. List internal feed servers
   in `ONX_FEED_PRIVATE_HOSTS`. Connector URLs are set by administrators only and may point to
   internal systems such as a SIEM.

## Health, logs and metrics

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | liveness: the process answers (no database access) |
| `GET /api/ready` | readiness: database and Redis answer; 503 otherwise |
| `GET /api/metrics` | Prometheus text format, bearer `ONX_METRICS_TOKEN`; 404 when the token is unset; blocked at the edge proxy, scrape `api:8000` on the internal network |

**Logs.** With `ONX_LOG_FORMAT=json` (the production default), the API writes one JSON object per
line. Each request produces one line with:
* `request_id`, `client`, `method`;
* `path` (without query string) and `route` (the route template);
* `status` and `duration_ms`.

The edge proxy logs the same `request_id` in its own JSON access log, and the API returns it in
`X-Request-ID`. A request can therefore be followed from the proxy to the API.

**Metrics.**

| Metric | What it shows |
|---|---|
| `onx_http_requests_total{method,route,status}` | requests by route template and status |
| `onx_http_request_duration_seconds` | request latency histogram |
| `onx_requests_rejected_total` | requests refused with 503 by admission control: the API is at capacity |
| `onx_jobs{status}`, `onx_jobs_oldest_queued_seconds` | worker backlog; age that grows means the worker is stalled |
| `onx_alerts`, `onx_incidents`, `onx_approvals`, `onx_tool_executions`, `onx_missions`, `onx_connectors` | gauges by status, read from the database at scrape time |
| `onx_websocket_clients` | open live-update connections |

| `onx_dependency_up{name}` | 1 when the API reaches the database, Redis, OpenSearch and object storage; the metrics endpoint still answers with `database` at 0 when PostgreSQL is down |
| `onx_auth_failures_15m` | refused sign-ins and second factors in the last 15 minutes, from the audit log |
| `onx_kill_switch_engaged` | 1 while the emergency stop halts autonomous agent actions |
| `onx_backup_last_success_timestamp_seconds`, `onx_backup_last_size_bytes` | last complete backup recorded by `scripts/backup.sh` |

## Monitoring and alerting

`docker-compose.monitoring.yml` adds Prometheus, Alertmanager, Grafana and exporters for PostgreSQL,
Redis and the host.

```sh
# in .env: ONX_METRICS_TOKEN (24+ characters), ONX_ALERT_WEBHOOK_URL, GRAFANA_ADMIN_PASSWORD
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d
```

* **Prometheus** scrapes each API replica (DNS discovery of the `api` service, so `--scale api=N` is
  followed), PostgreSQL (including WAL archiving status), Redis and the host. It is not published.
* **Alertmanager** posts each alert, and its resolution, as JSON to `ONX_ALERT_WEBHOOK_URL`. E-mail and
  Slack receivers are commented in `infrastructure/monitoring/alertmanager/alertmanager.yml`.
* **Grafana** listens on `127.0.0.1:3000` only, with the dashboard "OBSIDIAN NEXUS, operations"
  provisioned: service status, traffic and latency, background work, data protection.
  Reach it through an SSH tunnel or your own authenticated proxy.

![Grafana dashboard during the alerting drills: the oldest queued job grows while the worker is stopped](screenshots/grafana-operations.png)

More captures in `screenshots/ops/`. They show the Redis drill while it was active: Prometheus
targets and alerts, Alertmanager, and Grafana with Redis at 0. They also show console pages of the
recovered production lab instance.

**Alert rules** (`infrastructure/monitoring/prometheus/rules/onx.yml`, unit-tested with
`promtool test rules`):

| Alert | Severity | Condition |
|---|---|---|
| OnxApiDown | critical | an API replica does not answer for 2 minutes |
| OnxDependencyDown | critical | a replica cannot reach the database, Redis, OpenSearch or object storage for 2 minutes |
| OnxWorkerStalled | critical | the oldest queued job is older than 10 minutes, for 5 minutes |
| OnxHighErrorRate | warning | more than 5 % server errors for 10 minutes |
| OnxSlowRequests | warning | 95th percentile latency above 2 s for 15 minutes |
| OnxRequestsRejected | warning | admission control refuses requests: add replicas |
| OnxConnectorErrors | warning | a connector in error for 15 minutes |
| OnxApprovalsWaiting | info | an approval request waiting more than 4 hours |
| OnxKillSwitchEngaged | warning | the emergency stop is engaged |
| OnxSignInFailures | warning | more than 20 refused sign-ins in 15 minutes |
| OnxBackupStale, OnxBackupNeverRecorded | warning | no complete backup for 26 hours |
| OnxPitrBaseBackupStale, OnxPitrBaseBackupFailed | critical | no base backup for 26 hours, or the last one failed |
| OnxPitrOffsiteCopyStale | critical | the off-site copy is more than 2 hours behind |
| PostgresWalArchivingFailing, PostgresWalArchiveStale | critical, warning | WAL archiving fails, or nothing archived for an hour |
| PostgresDown, PostgresConnectionsHigh, RedisDown | critical, warning | database or Redis down, connections above 80 % |
| DiskSpaceLow | warning | less than 15 % free on a host file system |
| ExporterDown | warning | a monitoring target is down |
| Watchdog | none | always firing: route it to a dead man's switch |

**Test result.** The drills ran on the Compose lab stack with every service, exporter and the
monitoring overlay. Alerts went to a local HTTP receiver.

| Drill | Notification received |
|---|---|
| Redis stopped at 10:26:41 | RedisDown at 10:28:35, OnxDependencyDown (redis) at 10:29:31 |
| Worker stopped, one job queued at 10:30:34 | OnxWorkerStalled at 10:46:31 (10-minute threshold, then 5 minutes pending) |
| Redis restarted | both alerts resolved at 10:33:35 and 10:34:31 |
| Emergency stop engaged (by the earlier ZAP scan) | OnxKillSwitchEngaged |
| Host root file system 12 % free | DiskSpaceLow (a true condition on the lab host) |

## Capacity

Measured with `tests/load/onx-load.js` (k6) against the Compose stack on one 4-vCPU host. The
API, worker, PostgreSQL, Redis, OpenSearch and k6 shared that host. The mix was console reads
(SOC dashboard, alerts, events, incidents, vulnerabilities, current user) plus a log shipper
posting batches of 200 events. Detection ran inline on each batch, with OpenSearch indexing.

| Load | Result |
|---|---|
| 50 reads/s + 5 batches/s (1,000 events/s), 1 API replica, 2 min | 0 errors; p95 96 ms for reads, 136 ms per batch |
| 200 reads/s + 10 batches/s, 1 API replica | saturated at about 76 requests/s; 0 errors, latency held at 3 to 4 s by admission control |
| 400 reads/s + 20 batches/s, 1 API replica | 0 errors, about 58 requests/s, latency about 5 s |
| 130 reads/s + 7 batches/s, 2 API replicas | 0 errors, about 112 requests/s |

One API process saturates its CPU at about 75 to 80 requests per second of this mix. Scale out
with API replicas: `docker compose up -d --scale api=N`, or `api.replicas` in Helm. Each replica
processes `ONX_MAX_CONCURRENT_REQUESTS` requests at once (default: the database pool size, 10).
The rest wait without holding a thread, up to `ONX_REQUEST_QUEUE_SECONDS` (15 s), then receive
503 with `Retry-After`. The maintenance cycle runs in one process at a time, under a PostgreSQL
advisory lock.

**Database connections.**
* Each API replica uses up to twice `ONX_DB_POOL_SIZE`.
* Each worker process uses up to its thread count plus 3.
* Keep the total under PostgreSQL's `max_connections`. The Helm chart refuses to render when it
  could be exceeded.

Re-run the load test after changing hardware or the event mix. Use a dedicated account, against
the API directly. The edge proxy limits each client address to 20 requests per second.

## Backup and restore

```sh
scripts/backup.sh /srv/backups                         # stack running
scripts/restore.sh /srv/backups/onx-<stamp> --yes      # replaces the data
```

**What a backup contains.**
* A custom-format `pg_dump`.
* The schema version.
* A copy of the evidence bucket, with the object count checked against the bucket listing.
* The API data volume.
* A `SHA256SUMS` manifest.

OpenSearch is not backed up: it mirrors PostgreSQL. The restore rebuilds it with
`python -m onx.manage reindex-events`, which also repairs the mirror after an indexing outage.

**What a restore does.**
1. Checks the manifest.
2. Stops the API, worker and proxy.
3. Recreates the database from the dump.
4. Copies the objects back.
5. Restores the data volume.
6. Clears Redis (queue and rate-limit state).
7. Starts the application. Migrations run if the backup is from an older version.
8. Reindexes.

The evidence bucket uses object lock, so restore into a new deployment or an empty bucket.

**Test result.** The test ran on the Compose stack with 472,600 events and evidence in object
storage. It removed every volume, started a fresh stack with the same secrets, then restored.
* Duration: 46 seconds.
* Row counts were identical.
* The evidence downloaded with the same SHA-256.
* A connector secret still decrypted.
* Full-text search answered again.

**Not in the backup.**
* The `.env` file and the TLS certificate.
* Copy `/srv/backups` to another site as well: the backup directory is on this host.

**Schedule.** `infrastructure/systemd/onx-backup.service` and `onx-backup.timer` run the backup
daily at 01:30 UTC and keep the last 14. Each complete backup is recorded with
`python -m onx.manage record-backup`, exported as `onx_backup_last_success_timestamp_seconds`; the
OnxBackupStale alert fires when backups stop.

## Continuous backup and point-in-time recovery

The daily backup loses up to a day of data. The continuous backup reduces that to about a minute
for the database:

* **WAL archiving.** PostgreSQL archives each WAL segment, compressed, to the `pgarchive` volume.
  It archives at least every `ONX_PITR_ARCHIVE_TIMEOUT` seconds (60) while there are writes. A
  segment is never overwritten.
* **Base backups.** The `pitr-backup` service takes a compressed base backup every
  `ONX_PITR_BASE_INTERVAL_HOURS` (24) and keeps `ONX_PITR_KEEP` of them (7). It removes the WAL
  that no kept base backup needs.
* **Off-site copy.** The `pitr-offsite` service copies the archive to an S3 bucket every
  `ONX_PITR_SYNC_SECONDS` (60), and never deletes anything remotely. The default target is a bucket
  on the local MinIO: it does **not** survive the loss of the host. Set `ONX_PITR_S3_*` to a bucket in
  another site or provider, with a lifecycle rule or object lock for retention.
  * The archive is stored under `clusters/<system identifier>/`. A rebuilt host starts a new, empty
    database whose WAL file names repeat the old ones, and must not overwrite the archive it is
    about to restore from.
  * `scripts/backup.sh` also copies each complete backup there, under `complete/`, and checks the
    object count. Set `ONX_BACKUP_OFFSITE=false` to skip it.

**Data loss window.** Measured on the lab stack:
* A write reached the local archive 33 s and 61 s later in two probes. Once, a segment closed
  2 min 50 s after its last write.
* The off-site copy adds up to `ONX_PITR_SYNC_SECONDS` (60 s).

Losing the host therefore loses the last 1 to 4 minutes of database writes. It also loses the
evidence and API data written since the last complete backup.

All three report to Prometheus through the node exporter, and alerts fire when one stops.

```sh
scripts/pitr-restore.sh --target "2026-12-04 10:30:00" --yes    # the database as it was at that UTC time
scripts/pitr-restore.sh --target latest --yes                    # everything archived (after a disk loss)
scripts/pitr-restore.sh --target latest --from-offsite --yes     # this host's archive is lost too
```

The restore:
1. Stops the application and the database.
2. Keeps the current data directory as `pre-restore-<time>.tar.gz` in the archive volume.
3. Starts from the last base backup before the target and replays the archived WAL up to it.
4. Restarts everything, then rebuilds the OpenSearch mirror from scratch
   (`reindex-events --reset`), so that events after the target leave it too.
5. Takes a new base backup at once, on the new time line.

Evidence objects and the API data volume are not rolled back; use `scripts/restore.sh` for those.

**Loss of the host.** On a new host, use the repository and the same `.env` (`ONX_SECRETS_KEY` above
all). Start the stack, then run:

```sh
scripts/disaster-recover.sh /srv/restore --yes
```

It takes everything from the off-site bucket:
1. Fetches the newest complete backup and checks its manifest (`scripts/fetch-backup.sh`).
2. Restores the evidence, the API data volume and the database dump (`scripts/restore.sh`).
3. Replays the database's continuous archive on top of the dump, up to the last segment that
   reached the bucket (`pitr-restore.sh --target latest --from-offsite`).

**Disaster recovery drill.** The off-site site was a separate MinIO, outside the Compose project.
1. A complete backup was copied there (481 of 481 files).
2. After it, 50 events and marker rows were written.
3. Every volume was deleted: database, archive, local MinIO, API data and local backups.
4. A fresh stack was started with the same `.env`. Its empty database sent its own archive to a
   separate prefix, so the original archive was left intact.
5. `scripts/disaster-recover.sh` ran from the off-site bucket alone, in 115 seconds.

Results:
* The dump held 472,687 events. Replaying the archive brought back the 50 written after it,
  472,737 in all, the same as before the loss.
* The audit log, users, evidence records and marker rows were identical, including three rows
  written 6 minutes after the backup.
* The administrator signed in with the old password.
* An evidence file downloaded with its recorded SHA-256.
* The stored connector secret decrypted.
* The archive continued under the original cluster identifier, with a new base backup at once.

**Test result.** The drill ran on the Compose lab stack with 472,600 events.
1. A marker row was written, the target time noted (10:46:56), and a second marker written.
2. Every event was deleted, to simulate an operator mistake.
3. `pitr-restore.sh --target "2026-12-04 10:46:56"` ran 75 seconds later.

Results:
* Duration: 69 seconds.
* All 472,600 events were back, in PostgreSQL and in the rebuilt OpenSearch mirror.
* Only the first marker row was present.
* The database was on time line 2.
* A new base backup was taken at once, and the console answered.
* The base backup, WAL and off-site copy metrics reached Prometheus.

## Security checks performed

All checks ran on the platform itself and on its own lab instance, never on third-party systems.

| Check | Result |
|---|---|
| Authorization review | every API route outside sign-in declares a named permission (test `test_route_security.py`) |
| `pip-audit` on the locked dependencies | no known vulnerability |
| `npm audit --omit=dev` | no known vulnerability (React Router 7) |
| Trivy, API and console images | no fixable high or critical vulnerability |
| Trivy, third-party images | PostgreSQL, Redis and nginx are rebuilt with Alpine security updates (`docker compose build --pull`). The PostgreSQL image's `gosu` binary, used only at container start, carries Go standard library findings until the upstream image is rebuilt |
| OWASP ZAP API scan (OpenAPI, authenticated as administrator, active) on a local production-mode instance | First authenticated run: 1,255 server errors from unvalidated input, fixed. Final run: no failure, no server error in about 33,000 requests reaching 68 routes successfully. One warning: the audit log shows client IP addresses, by design |
| OWASP ZAP baseline (passive) of the console through the edge proxy | no failure. Warnings accepted: `style-src 'unsafe-inline'` (inline styles set by React, Framer Motion and Recharts), `no-store` caching, a status label read as a comment |

**Code review fixes.**
* Threat intel feed URLs could reach internal services (SSRF): fixed.
* CSV exports could carry spreadsheet formulas from log data: now neutralised.
* Uploaded tool output over 30 MiB was silently truncated: now refused.
* Async endpoints made blocking database calls on the event loop, which stalled the API under
  load: fixed.
* Concurrent requests could read the same last audit entry and fork the hash chain. The load test
  created 178 forks in 5,480 entries, and the verification then reported tampering that had not
  happened. Appends are now serialized with a PostgreSQL transaction lock. A test with 8
  concurrent writers fails without the lock and passes with it. Chains written before the fix
  keep their forks: the log is append-only and is not rewritten.

CI runs `pip-audit`, `npm audit` and Trivy on every push. The ZAP scans are not in CI: they need a
running stack and about 40 minutes, so run them before each release.

## High availability on Kubernetes

The Helm chart (`infrastructure/helm/obsidian-nexus`) is the high-availability deployment. Compose
runs on one host: its availability is that host's, and its protection against losing that host is
the off-site copy above.

| Component | High availability in the chart |
|---|---|
| API, worker, console | 2 replicas each, spread over nodes and zones; a PodDisruptionBudget keeps one up during drains; optional CPU autoscaling of the API (`api.autoscaling`) |
| PostgreSQL | CloudNativePG cluster of 3 instances on separate nodes, automatic failover. Optional synchronous replication (`synchronousReplicas: 1`) so that a failover loses no committed transaction |
| PostgreSQL backup | `postgresql.cloudnativepg.backup`: WAL archiving and daily base backups to an object store through the Barman Cloud plugin (CloudNativePG 1.30+, cert-manager), with a recovery window (`retentionPolicy`) |
| Monitoring | ServiceMonitor (API), PodMonitor (PostgreSQL), PrometheusRule (the same API alerts as Compose, plus backup, archiving, replica lag and lost instances) |
| Redis | `redis.mode=sentinel`: three Redis servers with Sentinel. A lost primary is replaced after about 6 seconds (measured with `ci/test-redis-ha.sh`, which CI runs); api and worker follow the new primary. `internal` is one instance: the queue and rate limits pause while it restarts |
| Tool runs | `sandbox.mode=kubernetes`: one Job per run in the sandbox namespace, NetworkPolicies per tool type |
| OpenSearch, object storage | external services (`opensearch.url`, `storage.s3`): use their own replicated deployments |

The chart refuses values that could not work:
* database connections above `max_connections` (with the API's maximum autoscaled replicas);
* backup without a destination or credentials;
* more synchronous replicas than instances.

CI renders the chart with all of this turned on (`ci/high-availability.yaml`) and validates it with
kubeconform. It has not been installed on a cluster here: run a failover test on yours before going
live: `kubectl cnpg promote`, or delete the primary pod, while traffic runs. Do the same for Redis
(delete the pod that `SENTINEL get-master-addr-by-name onx` names) and run one tool through the
Kubernetes sandbox.

## Upgrades

From a version without organisations: migration 0003 creates the `platform`
organisation and assigns every existing row to it. Nothing else is required. Optional:
`python -m onx.manage reindex-events --reset` writes the organisation into OpenSearch documents
indexed before the upgrade (they are already shown to the platform organisation only).

1. Back up.
2. Pull the new version.
3. Run `docker compose build --pull`.
4. Run `docker compose up -d`.

Migrations run when the API starts, one replica at a time. To run them yourself, set
`ONX_AUTO_MIGRATE=false` and run `python -m onx.manage migrate`. Dependencies are pinned with
hashes in `backend/requirements.lock`. After editing `requirements.in`, regenerate the lock with
`scripts/lock-requirements.sh`.
