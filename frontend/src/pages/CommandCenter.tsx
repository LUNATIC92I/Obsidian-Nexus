import { Link } from 'react-router-dom'
import { ApprovalQueue } from '../components/Approvals'
import { KillSwitch } from '../components/KillSwitch'
import { Demo, Empty, ErrorBox, PageHeader, Panel, Sev, Stat, Status } from '../components/ui'
import { useAuth } from '../lib/auth'
import { ago } from '../lib/format'
import { useApi } from '../lib/hooks'

export default function CommandCenter() {
  const { can } = useAuth()
  const dash = useApi<any>('/soc/dashboard', { refreshOn: ['alerts', 'events'], interval: 30000 })
  const alerts = useApi<any[]>('/alerts?status=new&limit=12', { refreshOn: ['alerts'], interval: 30000 })
  const missions = useApi<any[]>(can('agents:read') ? '/missions' : null, { refreshOn: ['missions'] })
  const runs = useApi<any[]>(can('agents:read') ? '/agents/runs?limit=8' : null, { refreshOn: ['agents'] })
  const jobs = useApi<any[]>(can('settings:read') ? '/jobs?limit=10' : null, { refreshOn: ['jobs'] })
  const st = useApi<any>('/system/status', { refreshOn: ['jobs', 'approvals', 'system'] })
  const d = dash.data
  const activeMissions = (missions.data || []).filter((m) => ['running', 'awaiting_approval', 'paused', 'planned'].includes(m.status))
  return (
    <div>
      <PageHeader title="Command Center" subtitle="What needs a decision now: new alerts, approvals, running missions and agent activity." actions={<KillSwitch />} />
      <ErrorBox error={dash.error} />
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3 mb-4">
        <Stat label="Pending alerts" value={d?.pending_alerts ?? '…'} tone="orange" />
        <Stat label="Critical alerts" value={d?.critical_alerts ?? '…'} tone="red" />
        <Stat label="Active incidents" value={d?.active_incidents ?? '…'} tone="orange" />
        <Stat label="Pending approvals" value={st.data?.pending_approvals ?? '…'} tone="cyan" />
        <Stat label="Active missions" value={activeMissions.length} tone="blue" />
        <Stat label="Jobs" value={st.data ? Object.entries(st.data.jobs || {}).map(([k, v]) => `${v} ${k}`).join(' · ') || 'idle' : '…'} tone="grey" />
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <Panel title="New alerts" actions={<Link className="text-[11.5px] text-cyan-400" to="/soc">triage</Link>} bodyClass="p-0 max-h-[420px] overflow-y-auto">
          {!alerts.data?.length ? <Empty>No new alerts.</Empty> : (
            <table className="tbl"><tbody>{alerts.data.map((a) => (
              <tr key={a.id}><td><Sev s={a.severity} /></td><td><Link to={`/soc?alert=${a.id}`} className="hover:text-cyan-300">{a.title}</Link> <Demo on={a.is_demo} /><div className="text-[11px] text-graphite-400">{a.source} · {a.host || 'n/a'} · {ago(a.created_at)}</div></td></tr>
            ))}</tbody></table>
          )}
        </Panel>
        <Panel title="Approvals waiting (four-eyes)" bodyClass="p-3 max-h-[420px] overflow-y-auto"><ApprovalQueue compact /></Panel>
        <Panel title="Missions in progress" actions={<Link className="text-[11.5px] text-cyan-400" to="/autonomous">open</Link>} bodyClass="p-0">
          {!activeMissions.length ? <Empty>No active missions.</Empty> : (
            <table className="tbl"><tbody>{activeMissions.map((m) => {
              return <tr key={m.id}><td><Link to={`/autonomous?id=${m.id}`} className="hover:text-cyan-300">{m.name}</Link><div className="text-[11px] text-graphite-400">{m.mission_type} · {m.autonomy}</div></td><td><Status s={m.status} /></td><td className="tabular-nums text-graphite-300">{m.tasks_done}/{m.tasks_total}</td></tr>
            })}</tbody></table>
          )}
        </Panel>
        <Panel title="Recent agent runs" actions={<Link className="text-[11.5px] text-cyan-400" to="/agents">open</Link>} bodyClass="p-0">
          {!runs.data?.length ? <Empty>No agent runs yet.</Empty> : (
            <table className="tbl"><tbody>{runs.data.map((r) => (
              <tr key={r.id}><td className="mono text-graphite-400">#{r.id}</td><td>{r.agent}<div className="text-[11px] text-graphite-400">{r.action} · by {r.launched_by}</div></td><td><Status s={r.status} /></td><td className="text-graphite-400 text-[11px]">{ago(r.created_at)}</td></tr>
            ))}</tbody></table>
          )}
        </Panel>
        {jobs.data && (
          <Panel title="Job queue" className="xl:col-span-2" bodyClass="p-0">
            {!jobs.data.length ? <Empty>No jobs.</Empty> : (
              <table className="tbl"><thead><tr><th>ID</th><th>Kind</th><th>Status</th><th>Requested by</th><th>Attempts</th><th>Error</th><th>Created</th></tr></thead><tbody>{jobs.data.map((j) => (
                <tr key={j.id}><td className="mono">{j.id}</td><td>{j.kind}</td><td><Status s={j.status} /></td><td>{j.requested_by}</td><td>{j.attempts}</td><td className="text-crit text-[11.5px]">{j.error}</td><td className="text-graphite-400">{ago(j.created_at)}</td></tr>
              ))}</tbody></table>
            )}
          </Panel>
        )}
      </div>
    </div>
  )
}
