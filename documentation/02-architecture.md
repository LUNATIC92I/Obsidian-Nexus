# Phase 2: Target architecture

```
                 ┌──────────────────────────── Browser ────────────────────────────┐
                 │ React + TS + Vite + Tailwind + Framer Motion + Recharts +       │
                 │ React Flow + MapLibre  (23 pages, JWT + MFA, live WebSocket)     │
                 └───────────────┬───────────────────────────────┬─────────────────┘
                                 │ HTTPS /api                    │ WSS /api/ws
                         ┌───────▼───────────────────────────────▼──────┐
                         │                 Nginx (TLS, headers)          │
                         └───────┬──────────────────────────────────────┘
                                 │
  ┌──────────────────────────────▼───────────────────────────────────────────────┐
  │ NEXUS CORE  (FastAPI, Pydantic, SQLAlchemy)                                   │
  │  auth/MFA/sessions · RBAC per module · rate limit · hash-chained audit log    │
  │  scope & ROE guard · approvals · kill switch · task queue · event bus (WS)    │
  ├──────────────┬──────────────┬──────────────┬──────────────┬──────────────────┤
  │ INTELLIGENCE │ OPERATIONS   │ DETECTION    │ AGENT ENGINE │ PLATFORM         │
  │ IOC, STIX,   │ SOC, alerts, │ Sigma eval,  │ 11 agents,   │ integrations,    │
  │ MISP, KQL,   │ incidents,   │ Sigma→KQL,   │ tool gateway,│ reports (PDF,    │
  │ enrichment,  │ cases, vuln, │ hunting      │ missions,    │ DOCX, CSV, JSON, │
  │ geo          │ pentest, DF  │ analytics    │ LLM adapters │ HTML), workflows │
  └──────┬───────┴──────┬───────┴──────┬───────┴──────┬───────┴────────┬─────────┘
         │              │              │              │                │
   PostgreSQL        Redis         OpenSearch      S3/MinIO        Tool sandbox
   (state)       (queue, rate)   (event search,   (evidence,      (docker run --rm,
                                  optional)        reports)        no network except
                                                                   scoped targets)
```

## Key design rules
1. **Every privileged action passes three gates**: RBAC permission, scope/ROE check, approval
   (for `impact >= high`). Agents call tools only through the same `ToolGateway` as humans; an
   agent's own permission set is intersected with the permissions of the user who launched it.
2. **Audit log is hash-chained** (`hash = sha256(prev_hash || canonical(entry))`), verifiable via
   `/api/audit/verify`. `infrastructure/database/harden.sql` adds triggers that refuse `UPDATE/DELETE` on `audit_log`
   and `custody_entries`.
3. **Pluggable backends** selected by environment variables:
   * queue: `inline` (dev/tests) or `dramatiq` (Redis);
   * event search: `sql` or `opensearch`;
   * object storage: `local` or `s3`;
   * LLM: `none` (deterministic), `openai_compatible` (OpenAI, vLLM, LM Studio...), `anthropic`,
     `ollama`.
4. **Truthfulness of data**: every record created from demo datasets has `is_demo = true`, and
   the UI shows a DEMO marker. Connectors expose real state and implementation level.
5. **No shell**: tools run with `subprocess` argument vectors built from typed schemas; targets
   are validated against the active engagement scope; execution happens in a disposable container
   when Docker is available (`ONX_SANDBOX=docker`), otherwise tools are refused unless
   `ONX_SANDBOX=local` is explicitly set (lab only).

## Repository layout
| Requested folder | Location |
|---|---|
| core | `backend/onx/core` |
| agents | `backend/onx/agents` |
| integrations | `backend/onx/integrations` |
| intelligence | `backend/onx/intelligence` |
| soc | `backend/onx/soc` |
| threat_hunting | `backend/onx/hunting` |
| pentest | `backend/onx/pentest` |
| vulnerability | `backend/onx/vulnerability` |
| forensics | `backend/onx/forensics` |
| automation | `backend/onx/automation` |
| detection_engineering | `backend/onx/detection` |
| database | `infrastructure/database` (SQL) + `backend/onx/models` |
| tests | `backend/tests` |

## Organisations
Tenant-owned tables carry `tenant_id` (`onx/core/tenancy.py`). The API binds each request's
database session to the caller's organisation; SQLAlchemy then adds the organisation to every
query (including relationship loads and `get`), assigns it to new rows and refuses a write that
crosses organisations. Jobs run in the organisation that queued them, live events reach only its
subscribers, OpenSearch documents carry it and every search filters on it. The audit chain is one
chain for the deployment, appended under an advisory lock.

## Data model (main tables)
tenants, users, sessions, audit_log, approvals, settings, assets, engagements (scope + ROE),
indicators, indicator_sightings, intel_feeds, security_events, alerts, incidents,
incident_events, cases, evidence, custody_entries, vulnerabilities, cves, detection_rules,
rule_tests, hunts, agent_runs, agent_steps, missions, mission_tasks, mission_facts,
tool_executions, workflows, workflow_runs, reports, connectors, task_jobs.
