# Helm chart: obsidian-nexus

Deploys the API, the Dramatiq worker and the console, with an Ingress and NetworkPolicies. The data
services can be external or created with the release:

| Service | `external` | Created by the chart |
|---|---|---|
| PostgreSQL | `ONX_DATABASE_URL` in the Secret | `postgresql.mode: cloudnativepg`: a CloudNativePG `Cluster` (the operator must be installed). The api and worker read the connection URI from the Secret the operator generates |
| Redis | `ONX_REDIS_URL` in the Secret (`redis://` or `redis+sentinel://`) | `redis.mode: internal`: one Redis with an append-only file on a volume and a generated password. `redis.mode: sentinel`: three Redis servers with Sentinel and automatic failover |
| OpenSearch | `opensearch.url` | Not created. `opensearch.enabled: false` stores events in PostgreSQL only |
| Object storage | `storage.backend: s3` (use object lock) | `storage.backend: local`: a ReadWriteMany volume shared by api and worker |

Schema migrations run when the API starts, under a PostgreSQL advisory lock, so several replicas
can start together. Tool execution is off by default (`sandbox.mode: disabled`); `sandbox.mode:
kubernetes` runs each tool as a Job (see "Tool sandbox" below).

## Install

```sh
# CloudNativePG operator, if PostgreSQL is created by the chart
kubectl apply --server-side -f \
  https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/release-1.25/releases/cnpg-1.25.1.yaml

# Secret (production). Keys: ONX_SECRET_KEY, ONX_SECRETS_KEY (Fernet key), ONX_BOOTSTRAP_ADMIN_PASSWORD,
# and ONX_DATABASE_URL / ONX_REDIS_URL / ONX_S3_ACCESS_KEY / ONX_S3_SECRET_KEY / ONX_LLM_API_KEY /
# ONX_OIDC_CLIENT_SECRET as needed.
kubectl create namespace onx
kubectl -n onx create secret generic onx-secrets --from-env-file=onx-secrets.env

helm install onx infrastructure/helm/obsidian-nexus -n onx \
  --set host=onx.example.org --set image.registry=registry.example.org \
  --set secrets.existingSecret=onx-secrets
```

Without `secrets.existingSecret`, the chart creates the Secret from `secrets.values` and generates
`ONX_SECRET_KEY` and `ONX_SECRETS_KEY`. Generated keys are kept on upgrade, and the Secret is kept
when the release is uninstalled: losing `ONX_SECRETS_KEY` makes stored connector credentials
unreadable. Keep a copy of it outside the cluster.

## Values checked at render time

* `postgresql.mode`, `redis.mode` and `storage.backend` must be one of the documented values.
* External PostgreSQL or Redis needs its URL in `secrets.values` or an existing Secret.
* `config` takes non-secret `ONX_*` settings only; secret keys (including `ONX_METRICS_TOKEN`) and
  `ONX_SANDBOX` (chosen with `sandbox.mode`) are refused.
* `sandbox.mode` is `disabled` or `kubernetes`; `kubernetes` needs `sandbox.scanCIDRs`.
* `redis.sentinel.replicas` is at least 3 and `redis.sentinel.quorum` between 2 and the replicas.
* The database connections the api and worker pools can open (`api.replicas`, or
  `api.autoscaling.maxReplicas` when autoscaling, x 2 x `api.dbPoolSize`,
  plus `worker.replicas` x `worker.processes` x (`worker.threads` + 3)) must stay 10 under
  `postgresql.maxConnections`, which the chart also sets on the CloudNativePG cluster.
* `postgresql.cloudnativepg.backup.enabled` needs `destinationPath` and `credentialsSecret`.
* `postgresql.cloudnativepg.synchronousReplicas` must be lower than `instances`.

## High availability

* **Application.** api, worker and console run 2 replicas, spread over nodes and zones
  (`highAvailability.topologySpread`), with a PodDisruptionBudget of one unavailable pod
  (`highAvailability.podDisruptionBudgets`). `api.autoscaling.enabled` adds a CPU-based
  HorizontalPodAutoscaler.
* **PostgreSQL.** 3 CloudNativePG instances with pod anti-affinity (`podAntiAffinityType`:
  `preferred` or `required`) and unsupervised switchover during upgrades. With
  `synchronousReplicas: 1`, each commit waits for one replica, so a failover loses no committed
  transaction.
* **Redis.** `redis.mode: internal` is a single pod with a persistent volume: background jobs pause
  while it restarts. `redis.mode: sentinel` runs three pods, each with a Redis server and a sentinel
  (`files/redis-ha.sh`). Pod 0 starts as primary, the others replicate it. When the primary is lost,
  the sentinels promote a replica after 5 seconds without answer; the api and worker ask the
  sentinels for the current primary (`ONX_REDIS_URL=redis+sentinel://...`) and resume, and a
  restarted pod joins the new primary as a replica. `ci/test-redis-ha.sh` checks this with real
  Redis servers (failover in about 6 seconds, data kept, old primary rejoins). Replication is
  asynchronous: writes acknowledged in the last instant before a failover can be lost. A managed
  Redis with Sentinel or a cloud service can be used instead with `redis.mode: external`.

## Tool sandbox

`sandbox.mode: kubernetes` makes the worker run each tool execution as a Kubernetes Job in
`sandbox.namespace` (the release namespace by default). Every run has still passed the ToolGateway:
permission, engagement scope and rules of engagement, and approval for high impact.

* The worker gets a service account bound to a Role in the sandbox namespace only: create, get and
  delete Jobs, list and get Pods, read Pod logs.
* Tool pods have no service account token, RuntimeDefault seccomp, every capability dropped, no
  privilege escalation, a read-only root filesystem with small temporary volumes, CPU and memory
  limits, and `activeDeadlineSeconds` at the tool time limit. `sandbox.runtimeClassName` (gVisor,
  Kata) adds a sandboxed runtime.
* NetworkPolicies: nothing reaches tool pods; scan tools (nmap, nuclei, httpx, ZAP, sslscan) reach
  only `sandbox.scanCIDRs` and DNS; passive recon tools (subfinder, amass) reach the Internet
  except `sandbox.privateCIDRs`. A CNI that enforces NetworkPolicies (Calico, Cilium) is required.
* The tool images run as root (with no capabilities): the sandbox namespace needs the Pod Security
  level `baseline`, not `restricted`. They must provide `/bin/sh`.
* Nuclei reads its templates from a PersistentVolumeClaim named `onx-nuclei-templates` in the
  sandbox namespace; create it and fill it with the template set.

The Job lifecycle is covered by tests against a recorded Kubernetes API (`backend/tests/test_kubejob.py`)
and the generated Job is validated against the Kubernetes 1.31 schema; it has not been run on a live
cluster from this repository's CI.

## Continuous backup and point-in-time recovery

Requirements:
* CloudNativePG 1.30 or newer.
* The Barman Cloud plugin, installed in the operator namespace. It needs cert-manager:
  `helm upgrade --install plugin-barman-cloud -n cnpg-system cnpg/plugin-barman-cloud`.

```yaml
postgresql:
  cloudnativepg:
    backup:
      enabled: true
      destinationPath: s3://onx-backups/postgresql   # a bucket in another site or provider
      endpointURL: ""                                # S3-compatible service URL; empty for AWS
      credentialsSecret: onx-backup-s3               # keys ACCESS_KEY_ID, ACCESS_SECRET_KEY
      retentionPolicy: 30d
      schedule: "0 0 2 * * *"
```

The chart then creates:
* an `ObjectStore`;
* the WAL archiver plugin on the cluster;
* a daily `ScheduledBackup`, with a first backup right after installation.

To recover to a point in time, create a new cluster from the object store. Point the release at
it, or rename it, once it is ready:

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: { name: onx-pg-restore }
spec:
  instances: 3
  storage: { size: 20Gi }
  bootstrap:
    recovery:
      source: origin
      recoveryTarget: { targetTime: "2026-12-04 10:30:00+00" }
  externalClusters:
    - name: origin
      plugin:
        name: barman-cloud.cloudnative-pg.io
        parameters: { barmanObjectName: onx-obsidian-nexus-pg-backup, serverName: onx-obsidian-nexus-pg }
```

## Monitoring

These need the Prometheus Operator CRDs:
* `monitoring.serviceMonitor` scrapes the api with the bearer token `ONX_METRICS_TOKEN` from the
  Secret. In lab mode, the chart generates it.
* `monitoring.podMonitor` scrapes the PostgreSQL instances.
* `monitoring.prometheusRule` installs `files/prometheus-rules.yml`. These are the API and security
  alerts of the Compose monitoring stack (CI checks that they match), plus base backup age and
  failure, WAL archiving, replica lag and lost instances.

`monitoring.labels` sets the labels your Prometheus selects on. The NetworkPolicy lets
`monitoring.prometheusNamespace` reach the metrics ports.

## Probes and proxies

The api's readiness probe is `/api/ready` (database and Redis), its liveness probe `/api/health`
(process only), so a database outage takes pods out of the Service without restarting them.
`api.forwardedAllowIps` lists who may set `X-Forwarded-For`; the default `*` relies on the
NetworkPolicy letting only the ingress controller reach the api. Metrics and operations are
described in `documentation/04-operations.md`.

## NetworkPolicies

Ingress to the release's pods is denied by default. Allowed: the ingress controller namespace to
the api and console; api and worker to Redis; api and worker to PostgreSQL, PostgreSQL instances to
each other, and the CloudNativePG operator namespace to the instances' status port.

## Validation

CI runs `helm lint`, renders the chart with the default values, with `ci/external-services.yaml` and
with `ci/high-availability.yaml` (autoscaling, synchronous replication, backup, monitoring),
checks that invalid values are refused, and validates the output with kubeconform in strict mode,
including the CloudNativePG, Barman Cloud and Prometheus Operator schemas. The chart has not been installed on a cluster from
this repository's tests.
