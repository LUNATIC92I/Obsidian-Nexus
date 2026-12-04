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
   * a plain-http `ONX_OIDC_REDIRECT_URI`;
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

Suggested alerts:
* `/api/ready` failing;
* `rate(onx_requests_rejected_total[5m]) > 0`;
* `onx_jobs_oldest_queued_seconds > 600`;
* `onx_approvals{status="pending"}` above zero for longer than your approval service level;
* `onx_connectors{status="error"} > 0`.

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
* On Kubernetes with CloudNativePG, the operator's own backups (`barmanObjectStore`) are the
  better tool for the database.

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

CI runs `pip-audit`, `npm audit` and Trivy on every push. The ZAP scans are not in CI: they need a
running stack and about 40 minutes, so run them before each release.

## Upgrades

1. Back up.
2. Pull the new version.
3. Run `docker compose build --pull`.
4. Run `docker compose up -d`.

Migrations run when the API starts, one replica at a time. To run them yourself, set
`ONX_AUTO_MIGRATE=false` and run `python -m onx.manage migrate`. Dependencies are pinned with
hashes in `backend/requirements.lock`. After editing `requirements.in`, regenerate the lock with
`scripts/lock-requirements.sh`.
