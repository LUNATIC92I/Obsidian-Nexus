import { Play, Plus } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { CoverageMatrix } from '../components/Coverage'
import { Badge, Busy, Empty, ErrorBox, Field, Json, Mitre, Modal, Note, PageHeader, Panel, ScoreBar, Status, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

export default function Hunting() {
  const [tab, setTab] = useState<'adhoc' | 'hunts' | 'coverage'>('adhoc')
  return (
    <div>
      <PageHeader title="Threat Hunting" subtitle="Behavioural analytics over stored telemetry, hypothesis-driven hunts with recorded conclusions, and ATT&CK coverage." />
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'adhoc', label: 'Analytics' }, { key: 'hunts', label: 'Hypothesis hunts' }, { key: 'coverage', label: 'ATT&CK coverage' }]} />
      {tab === 'adhoc' && <Adhoc />}
      {tab === 'hunts' && <Hunts />}
      {tab === 'coverage' && <Panel><CoverageMatrix /></Panel>}
    </div>
  )
}

export function HuntResults({ r }: { r: any }) {
  return (
    <div className="space-y-4">
      <div className="text-graphite-300 text-[12px]">{r.events} events examined · {r.findings.length} finding(s)</div>
      {r.suspicious_hosts?.length > 0 && (
        <div><div className="label">Hosts ranked by combined analytic score</div>
          <table className="tbl"><tbody>{r.suspicious_hosts.map((h: any) => <tr key={h.host}><td><Link className="text-cyan-400" to={`/soc?tab=investigate&host=${encodeURIComponent(h.host)}`}>{h.host}</Link></td><td className="w-40"><ScoreBar v={h.score} /></td><td className="text-[12px]">{h.analytics.join(', ')}</td><td><Mitre ids={h.techniques} /></td></tr>)}</tbody></table>
        </div>
      )}
      <div><div className="label">Findings</div>
        {!r.findings.length ? <Empty>No analytic fired in this window.</Empty> : (
          <table className="tbl"><thead><tr><th>Analytic</th><th>Host / user</th><th>Time</th><th>Detail</th><th>Conf.</th><th>Label</th><th>Events</th></tr></thead><tbody>{r.findings.map((f: any, i: number) => (
            <tr key={i}><td>{f.title}<div><Mitre ids={f.technique_ids} /></div></td><td className="text-[12px]">{f.host}<div className="text-graphite-400">{f.user}</div></td><td className="text-[11.5px] whitespace-nowrap">{fmtDate(f.ts)}</td><td className="mono text-[11.5px] break-all max-w-[420px]">{f.detail}</td><td>{f.confidence}</td><td><Status s={f.kind} /></td><td className="mono text-[11px]">{f.event_ids?.slice(0, 6).join(', ')}{f.event_ids?.length > 6 ? '…' : ''}</td></tr>
          ))}</tbody></table>
        )}
      </div>
      {r.kql && <div><div className="label">Equivalent KQL for Defender / Sentinel</div><Json value={r.kql} /></div>}
    </div>
  )
}

function Adhoc() {
  const { can } = useAuth()
  const an = useApi<any[]>('/hunting/analytics')
  const [sel, setSel] = useState<Set<string>>(new Set())
  const [days, setDays] = useState(7)
  const [host, setHost] = useState('')
  const run = useAction(() => api.post('/hunting/run', { analytics: [...sel], days, host: host || undefined }))
  return (
    <div className="grid xl:grid-cols-[400px_1fr] gap-4">
      <Panel title={`Analytics (${an.data?.length ?? 0})`} bodyClass="p-0 max-h-[640px] overflow-auto" actions={<button className="text-[11.5px] text-cyan-400" onClick={() => setSel(sel.size ? new Set() : new Set(an.data?.map((a) => a.key)))}>{sel.size ? 'clear' : 'select all'}</button>}>
        <ErrorBox error={an.error} />
        {an.data?.map((a) => (
          <label key={a.key} className="flex gap-2 px-3 py-2 border-b border-graphite-800 cursor-pointer hover:bg-graphite-800/50">
            <input type="checkbox" className="mt-1" checked={sel.has(a.key)} onChange={() => { const n = new Set(sel); n.has(a.key) ? n.delete(a.key) : n.add(a.key); setSel(n) }} />
            <div><div className="text-graphite-100">{a.title}</div><div className="text-[11.5px] text-graphite-400">{a.description}</div><Mitre ids={a.techniques} /></div>
          </label>
        ))}
      </Panel>
      <div className="space-y-4">
        <Panel>
          <div className="flex flex-wrap gap-3 items-end">
            <Field label="Window (days)"><input className="input w-24" type="number" min={1} max={90} value={days} onChange={(e) => setDays(Number(e.target.value))} /></Field>
            <Field label="Host filter (optional)"><input className="input w-56" value={host} onChange={(e) => setHost(e.target.value)} /></Field>
            <Busy busy={run.busy} disabled={!can('hunting:execute')} className="btn-primary" onClick={() => run.run()}><Play size={14} />Run {sel.size ? `${sel.size} analytic(s)` : 'all analytics'}</Busy>
          </div>
        </Panel>
        <ErrorBox error={run.error} />
        {run.result ? <Panel title="Results"><HuntResults r={run.result} /></Panel> : <Note>Select analytics (or none for all) and run them over the stored events. Findings are labelled fact when an event directly shows the behaviour, hypothesis when it is inferred.</Note>}
      </div>
    </div>
  )
}

function Hunts() {
  const { can } = useAuth()
  const list = useApi<any[]>('/hunts')
  const an = useApi<any[]>('/hunting/analytics')
  const [nw, setNw] = useState(false)
  const [open, setOpen] = useState<any | null>(null)
  const [f, setF] = useState({ name: '', hypothesis: '', analytics: [] as string[], days: 14 })
  const create = useAction(() => api.post('/hunts', { ...f, mitre_techniques: [] }))
  const exec = useAction((id: number) => api.post(`/hunts/${id}/execute`))
  const [concl, setConcl] = useState({ conclusion: '', status: 'closed' })
  const conclude = useAction((id: number) => api.patch(`/hunts/${id}`, concl))
  return (
    <>
      <div className="flex justify-end mb-3">{can('hunting:write') && <button className="btn-primary" onClick={() => setNw(true)}><Plus size={14} />New hunt</button>}</div>
      <ErrorBox error={list.error || exec.error} />
      <Panel bodyClass="p-0">
        {!list.data?.length ? <Empty>No hunts yet. A hunt records a hypothesis, the analytics used, results and a conclusion.</Empty> : (
          <table className="tbl"><thead><tr><th>Hunt</th><th>Hypothesis</th><th>Techniques</th><th>Status</th><th>Findings</th><th>Owner</th><th /></tr></thead><tbody>{list.data.map((h) => (
            <tr key={h.id}><td className="cursor-pointer hover:text-cyan-300" onClick={() => setOpen(h)}>{h.name}</td><td className="text-[12px] max-w-[360px]">{h.hypothesis}</td><td><Mitre ids={h.mitre_techniques} /></td><td><Status s={h.status} /></td><td>{h.results?.findings?.length ?? ''}</td><td className="text-[12px]">{h.owner}</td>
              <td>{can('hunting:execute') && <Busy busy={exec.busy} className="btn-ghost" onClick={async () => { const r = await exec.run(h.id); if (r) { list.reload(); setOpen(r) } }}><Play size={13} />Execute</Busy>}</td></tr>
          ))}</tbody></table>
        )}
      </Panel>
      <Modal open={nw} onClose={() => setNw(false)} title="New hypothesis hunt">
        <div className="space-y-3">
          <Field label="Name"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Hypothesis"><textarea className="input" rows={3} value={f.hypothesis} onChange={(e) => setF({ ...f, hypothesis: e.target.value })} placeholder="An adversary established persistence with scheduled tasks on workstations." /></Field>
          <Field label="Window (days)"><input className="input w-24" type="number" value={f.days} onChange={(e) => setF({ ...f, days: Number(e.target.value) })} /></Field>
          <div className="label">Analytics</div>
          <div className="max-h-56 overflow-auto border border-graphite-700 rounded-md p-2 space-y-1">{an.data?.map((a) => (
            <label key={a.key} className="flex gap-2 text-[12.5px]"><input type="checkbox" checked={f.analytics.includes(a.key)} onChange={(e) => setF({ ...f, analytics: e.target.checked ? [...f.analytics, a.key] : f.analytics.filter((x) => x !== a.key) })} />{a.title}</label>
          ))}</div>
          <ErrorBox error={create.error} />
          <div className="flex justify-end"><Busy busy={create.busy} className="btn-primary" onClick={async () => { if (await create.run()) { setNw(false); list.reload() } }}>Create</Busy></div>
        </div>
      </Modal>
      <Modal open={!!open} onClose={() => setOpen(null)} title={open?.name} wide>
        {open && (
          <div className="space-y-4">
            <div className="flex gap-2 items-center"><Status s={open.status} /><Badge>{open.owner}</Badge><span className="text-graphite-400 text-[12px]">{ago(open.updated_at)}</span></div>
            <p className="text-graphite-100">{open.hypothesis}</p>
            {open.results?.findings ? <HuntResults r={open.results} /> : <Empty>Not executed yet.</Empty>}
            {open.conclusion && <Note>Conclusion: {open.conclusion}</Note>}
            {can('hunting:write') && (
              <div className="border-t border-graphite-800 pt-3 space-y-2">
                <div className="label">Record conclusion</div>
                <textarea className="input" rows={2} value={concl.conclusion} onChange={(e) => setConcl({ ...concl, conclusion: e.target.value })} placeholder="Hypothesis confirmed / refuted, with reasoning" />
                <div className="flex gap-2"><select className="input w-48" value={concl.status} onChange={(e) => setConcl({ ...concl, status: e.target.value })}><option value="closed">closed</option><option value="escalated">escalated (threat confirmed)</option><option value="completed">completed</option></select>
                  <Busy busy={conclude.busy} className="btn-primary" onClick={async () => { const r = await conclude.run(open.id); if (r) { setOpen(r); list.reload() } }}>Save</Busy></div>
                <ErrorBox error={conclude.error} />
              </div>
            )}
          </div>
        )}
      </Modal>
    </>
  )
}
