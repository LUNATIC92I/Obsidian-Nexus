import { useState } from 'react'
import { AgentButton } from '../components/AgentButton'
import { Bars } from '../components/charts'
import { Badge, Demo, Empty, ErrorBox, Note, PageHeader, Panel, Stat } from '../components/ui'
import { qs } from '../lib/api'
import { fmtDate } from '../lib/format'
import { useApi } from '../lib/hooks'
import { EventsTable } from './SocOperations'

export default function Cloud() {
  const [days, setDays] = useState(30)
  const q = useApi<any>(`/cloud/summary?days=${days}`, { refreshOn: ['events'] })
  const evs = useApi<any[]>(`/events${qs({ category: 'cloud', limit: 200 })}`)
  const d = q.data
  return (
    <div>
      <PageHeader title="Cloud Security" subtitle="Cloud control-plane activity (AWS CloudTrail, Azure / Entra ID sign-ins and audit through connectors) and the cloud assets inventory."
        actions={<><select className="input w-32" value={days} onChange={(e) => setDays(Number(e.target.value))}><option value={1}>1 day</option><option value={7}>7 days</option><option value={30}>30 days</option><option value={90}>90 days</option></select>
          <AgentButton agent="cloud_security" action="review" params={{ days }} label="Cloud agent review" /></>} />
      <ErrorBox error={q.error} />
      {d && (
        <div className="space-y-4">
          {d.events === 0 && <Note>No cloud events yet. Ingest CloudTrail JSON in SOC Operations (format cloudtrail) or configure the Entra ID / Sentinel connectors.</Note>}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <Stat label="Cloud events" value={d.events} tone="cyan" /><Stat label="Distinct principals" value={d.by_principal.length} tone="blue" /><Stat label="Failed calls" value={d.errors} tone="orange" /><Stat label="Cloud assets" value={d.assets.length} tone="grey" />
          </div>
          <div className="grid xl:grid-cols-2 gap-4">
            <Panel title="API actions">{d.by_action.length ? <Bars horizontal height={260} data={d.by_action.slice(0, 12).map(([a, n]: [string, number]) => ({ a, n }))} x="a" y="n" color="#22d3ee" /> : <Empty />}</Panel>
            <Panel title="Principals" bodyClass="p-0"><table className="tbl"><tbody>{d.by_principal.map(([p, n]: [string, number]) => <tr key={p}><td className="mono text-[11.5px] break-all">{p}</td><td className="tabular-nums">{n}</td><td>{p.endsWith(':root') && <Badge tone="red">root</Badge>}</td></tr>)}</tbody></table></Panel>
          </div>
          <Panel title="Cloud assets" bodyClass="p-0">
            {!d.assets.length ? <Empty>No cloud assets in the inventory.</Empty> : <table className="tbl"><thead><tr><th>Name</th><th>Provider</th><th>Environment</th><th>Criticality</th><th>Exposed</th><th>Added</th></tr></thead><tbody>{d.assets.map((a: any) => <tr key={a.id}><td>{a.name} <Demo on={a.is_demo} /></td><td>{a.cloud_provider}</td><td>{a.environment}</td><td>{a.criticality}</td><td>{a.internet_exposed ? 'yes' : 'no'}</td><td className="text-[11.5px]">{fmtDate(a.created_at)}</td></tr>)}</tbody></table>}
          </Panel>
          <Panel title="Recent cloud events" bodyClass="p-2">{evs.data?.length ? <EventsTable rows={evs.data} /> : <Empty />}</Panel>
        </div>
      )}
    </div>
  )
}
