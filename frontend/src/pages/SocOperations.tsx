import { ArrowUpRight, Search, Upload } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { EntityGraph } from '../components/EntityGraph'
import { Badge, Busy, Demo, Empty, ErrorBox, Field, Json, KV, Mitre, Modal, Note, PageHeader, Panel, Sev, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

type Tab = 'alerts' | 'events' | 'investigate' | 'anomalies' | 'cases' | 'ingest'

export default function SocOperations() {
  const [sp] = useSearchParams()
  const [tab, setTab] = useState<Tab>((sp.get('tab') as Tab) || 'alerts')
  return (
    <div>
      <PageHeader title="SOC Operations" subtitle="Alert triage, event search, entity investigation (CAIRN-style timeline, graph and case blackboard) and telemetry ingestion." />
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'alerts', label: 'Alert queue' }, { key: 'events', label: 'Event search' }, { key: 'investigate', label: 'Investigation' }, { key: 'anomalies', label: 'Anomalies' }, { key: 'cases', label: 'Cases' }, { key: 'ingest', label: 'Ingest telemetry' }]} />
      {tab === 'alerts' && <Alerts openId={sp.get('alert')} />}
      {tab === 'events' && <Events />}
      {tab === 'investigate' && <Investigate />}
      {tab === 'anomalies' && <Anomalies />}
      {tab === 'cases' && <Cases />}
      {tab === 'ingest' && <Ingest />}
    </div>
  )
}

function Alerts({ openId }: { openId: string | null }) {
  const { can } = useAuth()
  const [f, setF] = useState({ status: '', severity: '', source: '', q: '' })
  const [ap, setAp] = useState(f)
  const list = useApi<any[]>(`/alerts${qs({ ...ap, limit: 300 })}`, { refreshOn: ['alerts'] })
  const [sel, setSel] = useState<Set<number>>(new Set())
  const [open, setOpen] = useState<number | null>(openId ? Number(openId) : null)
  const [esc, setEsc] = useState(false)
  const toggle = (id: number) => setSel((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n })
  return (
    <>
      <div className="flex flex-wrap gap-2 mb-3">
        <input className="input w-60" placeholder="Search title, host, user" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} onKeyDown={(e) => e.key === 'Enter' && setAp(f)} />
        <select className="input w-36" value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}><option value="">any status</option>{['new', 'triaged', 'in_progress', 'closed', 'false_positive'].map((s) => <option key={s}>{s}</option>)}</select>
        <select className="input w-36" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}><option value="">any severity</option>{['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s}>{s}</option>)}</select>
        <select className="input w-40" value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })}><option value="">any source</option>{['detection_rule', 'ioc_match', 'hunting', 'manual', 'connector', 'anomaly'].map((s) => <option key={s}>{s}</option>)}</select>
        <button className="btn-ghost" onClick={() => setAp(f)}><Search size={14} />Filter</button>
        <div className="flex-1" />
        {can('incidents:write') && <button className="btn-warn" disabled={!sel.size} onClick={() => setEsc(true)}><ArrowUpRight size={14} />Escalate {sel.size || ''} to incident</button>}
      </div>
      <ErrorBox error={list.error} />
      <Panel bodyClass="p-0 max-h-[680px] overflow-auto">
        {!list.data?.length ? <Empty>No alerts.</Empty> : (
          <table className="tbl"><thead><tr><th /><th>Severity</th><th>Alert</th><th>Source</th><th>Host / user</th><th>ATT&CK</th><th>Status</th><th>Incident</th><th>Created</th></tr></thead>
            <tbody>{list.data.map((a) => (
              <tr key={a.id}>
                <td><input type="checkbox" checked={sel.has(a.id)} onChange={() => toggle(a.id)} /></td>
                <td><Sev s={a.severity} /></td>
                <td className="cursor-pointer" onClick={() => setOpen(a.id)}><span className="hover:text-cyan-300">{a.title}</span> <Demo on={a.is_demo} /></td>
                <td className="text-[12px]">{a.source}</td><td className="text-[12px]">{a.host}<div className="text-graphite-400">{a.user}</div></td>
                <td><Mitre ids={a.mitre_techniques} /></td><td><Status s={a.status} /></td>
                <td>{a.incident_id ? <Link className="text-cyan-400" to={`/incidents?id=${a.incident_id}`}>#{a.incident_id}</Link> : ''}</td>
                <td className="text-[11.5px] text-graphite-400 whitespace-nowrap">{ago(a.created_at)}</td>
              </tr>
            ))}</tbody></table>
        )}
      </Panel>
      <AlertDetail id={open} onClose={() => setOpen(null)} onChanged={list.reload} />
      <Escalate open={esc} ids={[...sel]} onClose={() => setEsc(false)} onDone={() => { setEsc(false); setSel(new Set()); list.reload() }} />
    </>
  )
}

function AlertDetail({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const q = useApi<any>(id ? `/alerts/${id}` : null)
  const patch = useAction((body: any) => api.patch(`/alerts/${id}`, body))
  const a = q.data
  return (
    <Modal open={!!id} onClose={onClose} title={a ? <span>{a.title} <Demo on={a.is_demo} /></span> : 'Alert'} wide>
      <ErrorBox error={q.error || patch.error} />
      {a && (
        <div className="space-y-4">
          <div className="grid md:grid-cols-2 gap-4">
            <KV items={[['Severity', <Sev key="s" s={a.severity} />], ['Status', <Status key="st" s={a.status} />], ['Source', a.source], ['Rule', a.rule_id ? `#${a.rule_id}` : ''], ['Host', a.host], ['User', a.user],
              ['Techniques', <Mitre key="m" ids={a.mitre_techniques} />], ['First event', fmtDate(a.first_event_at)], ['Created', fmtDate(a.created_at)], ['Assigned', a.assigned_to], ['Indicators', a.indicator_ids?.join(', ')],
              ['Incident', a.incident_id ? <Link key="i" className="text-cyan-400" to={`/incidents?id=${a.incident_id}`}>#{a.incident_id}</Link> : 'none']]} />
            <div><div className="label">Description</div><p className="text-graphite-200 whitespace-pre-wrap">{a.description}</p>
              {can('soc:write') && <div className="flex flex-wrap gap-2 mt-3">
                {['triaged', 'in_progress', 'closed', 'false_positive'].filter((s) => s !== a.status).map((s) => <button key={s} className="btn-ghost" onClick={async () => { if (await patch.run({ status: s })) { q.reload(); onChanged() } }}>{s.replace('_', ' ')}</button>)}
                <button className="btn-ghost" onClick={async () => { if (await patch.run({ assigned_to: '' + (prompt('Assign to (username)') ?? '') })) { q.reload(); onChanged() } }}>Assign</button>
              </div>}
              {a.host && <Link to={`/soc?tab=investigate&host=${encodeURIComponent(a.host)}`} className="text-cyan-400 text-[12px] mt-3 inline-block">investigate host {a.host}</Link>}
            </div>
          </div>
          <div><div className="label">Matched events ({a.events?.length ?? 0})</div>{a.events?.length ? <EventsTable rows={a.events} /> : <Empty>No linked events.</Empty>}</div>
        </div>
      )}
    </Modal>
  )
}

function Escalate({ open, ids, onClose, onDone }: { open: boolean; ids: number[]; onClose: () => void; onDone: () => void }) {
  const [title, setTitle] = useState('')
  const [inc, setInc] = useState('')
  const a = useAction(() => api.post('/alerts/escalate', { alert_ids: ids, title: title || undefined, incident_id: inc ? Number(inc) : undefined }))
  return (
    <Modal open={open} onClose={onClose} title={`Escalate ${ids.length} alert(s)`}>
      <div className="space-y-3">
        <Field label="New incident title (blank = derived)"><input className="input" value={title} onChange={(e) => setTitle(e.target.value)} /></Field>
        <Field label="Or attach to existing incident ID"><input className="input" value={inc} onChange={(e) => setInc(e.target.value)} /></Field>
        <ErrorBox error={a.error} />
        <div className="flex justify-end"><Busy busy={a.busy} className="btn-warn" onClick={async () => { if (await a.run()) onDone() }}>Escalate</Busy></div>
      </div>
    </Modal>
  )
}

export function EventsTable({ rows, onOpen }: { rows: any[]; onOpen?: (id: number) => void }) {
  return (
    <div className="overflow-auto max-h-[520px] border border-graphite-800 rounded-md">
      <table className="tbl"><thead><tr><th>Time</th><th>Source</th><th>Category</th><th>Host</th><th>User</th><th>Detail</th></tr></thead>
        <tbody>{rows.map((e) => (
          <tr key={e.id} className={onOpen ? 'cursor-pointer' : ''} onClick={() => onOpen?.(e.id)}>
            <td className="whitespace-nowrap text-[11.5px]">{fmtDate(e.ts)}</td><td className="text-[12px]">{e.source}</td><td className="text-[12px]">{e.category}/{e.action}</td><td className="text-[12px]">{e.host}</td><td className="text-[12px]">{e.user}</td>
            <td className="mono text-[11.5px] max-w-[520px] break-all">{e.command_line || e.domain || e.url || [e.src_ip, e.dst_ip && `${e.dst_ip}:${e.dst_port ?? ''}`].filter(Boolean).join(' -> ') || e.process_name || e.file_path} {e.is_demo && <Demo on />}</td>
          </tr>
        ))}</tbody></table>
    </div>
  )
}

function Events() {
  const [f, setF] = useState({ q: '', host: '', user: '', ip: '', category: '', source: '', since: '', until: '' })
  const [ap, setAp] = useState(f)
  const list = useApi<any[]>(`/events${qs({ ...ap, limit: 300 })}`)
  const [open, setOpen] = useState<number | null>(null)
  const ev = useApi<any>(open ? `/events/${open}` : null)
  return (
    <>
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-2 mb-3">
        {(['q', 'host', 'user', 'ip', 'category', 'source'] as const).map((k) => <input key={k} className="input" placeholder={k === 'q' ? 'free text' : k} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} onKeyDown={(e) => e.key === 'Enter' && setAp(f)} />)}
        <input className="input" type="datetime-local" value={f.since} onChange={(e) => setF({ ...f, since: e.target.value })} title="since" />
        <button className="btn-primary" onClick={() => setAp(f)}><Search size={14} />Search</button>
      </div>
      <ErrorBox error={list.error} />
      {list.data && (list.data.length ? <EventsTable rows={list.data} onOpen={setOpen} /> : <Empty>No events match.</Empty>)}
      <Modal open={!!open} onClose={() => setOpen(null)} title={`Event #${open}`} wide>{ev.data ? <Json value={ev.data} /> : <ErrorBox error={ev.error} />}</Modal>
    </>
  )
}

function Investigate() {
  const [sp] = useSearchParams()
  const [et, setEt] = useState('host')
  const [val, setVal] = useState(sp.get('host') || '')
  const [hours, setHours] = useState('48')
  const [target, setTarget] = useState<{ et: string; val: string } | null>(sp.get('host') ? { et: 'host', val: sp.get('host')! } : null)
  const tl = useApi<any>(target ? `/investigate/timeline${qs({ entity_type: target.et, value: target.val })}` : null)
  const graph = useApi<any>(`/investigate/graph${qs({ hours, host: target?.et === 'host' ? target.val : '' })}`)
  const [node, setNode] = useState<any | null>(null)
  useEffect(() => { if (node) { const [t, ...rest] = node.id.split(':'); if (['host', 'user', 'ip', 'domain', 'process', 'hash'].includes(t)) { setEt(t); setVal(rest.join(':')) } } }, [node])
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2 items-end">
        <Field label="Entity type"><select className="input w-32" value={et} onChange={(e) => setEt(e.target.value)}>{['host', 'user', 'ip', 'domain', 'process', 'hash'].map((t) => <option key={t}>{t}</option>)}</select></Field>
        <Field label="Value"><input className="input w-72 mono" value={val} onChange={(e) => setVal(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && setTarget({ et, val })} /></Field>
        <Field label="Graph window"><select className="input w-32" value={hours} onChange={(e) => setHours(e.target.value)}><option value="24">24 h</option><option value="48">48 h</option><option value="168">7 days</option></select></Field>
        <button className="btn-primary" onClick={() => setTarget({ et, val })}>Investigate</button>
        {target && <button className="btn-ghost" onClick={() => { setTarget(null); setVal('') }}>Clear</button>}
      </div>
      <Panel title={`Entity graph${target?.et === 'host' ? ` around ${target.val}` : ' (all hosts)'}`} bodyClass="p-2">
        <ErrorBox error={graph.error} />
        {graph.data?.nodes?.length ? <EntityGraph nodes={graph.data.nodes} edges={graph.data.edges} onSelect={setNode} /> : <Empty>No relationships in this window.</Empty>}
        <p className="text-[11.5px] text-graphite-400 mt-2">Select a node to load it as the investigated entity.</p>
      </Panel>
      {target && (
        <Panel title={`Timeline: ${target.et} ${target.val}`} bodyClass="p-0 max-h-[560px] overflow-auto">
          <ErrorBox error={tl.error} />
          {tl.data && (tl.data.timeline.length ? (
            <ol className="relative ml-6 my-3 border-l border-graphite-700">
              {tl.data.timeline.map((e: any) => (
                <li key={e.id} className="ml-4 py-1.5">
                  <span className="absolute -left-[5px] w-2.5 h-2.5 rounded-full mt-1" style={{ background: e.severity === 'info' ? '#3a4452' : e.severity === 'critical' ? '#ff3b5c' : e.severity === 'high' ? '#ff7a1a' : '#22d3ee' }} />
                  <div className="text-[11px] text-graphite-400">{fmtDate(e.ts)} · {e.source}/{e.category} · {e.host} {e.user}</div>
                  <div className="mono text-[12px] text-graphite-100 break-all">{e.summary}</div>
                </li>
              ))}
            </ol>
          ) : <Empty>No events for this entity.</Empty>)}
        </Panel>
      )}
    </div>
  )
}

function Anomalies() {
  const [days, setDays] = useState(7)
  const q = useApi<any[]>(`/investigate/anomalies?days=${days}`)
  return (
    <>
      <div className="flex gap-2 mb-3">{[1, 7, 30].map((d) => <button key={d} className={d === days ? 'btn-primary' : 'btn-ghost'} onClick={() => setDays(d)}>{d} day(s)</button>)}</div>
      <Note>Anomalies are statistical outliers (volume spikes, rare process lineage, first-seen logons). They are hypotheses to investigate, not confirmed malicious activity.</Note>
      <ErrorBox error={q.error} />
      <Panel bodyClass="p-0 mt-3">
        {!q.data?.length ? <Empty>No anomalies.</Empty> : (
          <table className="tbl"><thead><tr><th>Type</th><th>Entity</th><th>Time</th><th>Score</th><th>Detail</th><th>Label</th></tr></thead><tbody>{q.data.map((a, i) => (
            <tr key={i}><td><Badge tone="orange">{a.type.replace(/_/g, ' ')}</Badge></td><td><Link className="text-cyan-400" to={`/soc?tab=investigate&host=${encodeURIComponent(a.entity)}`}>{a.entity}</Link></td><td className="text-[11.5px]">{fmtDate(a.ts)}</td><td className="tabular-nums">{a.score}</td><td className="mono text-[11.5px]">{a.detail}</td><td><Status s={a.kind} /></td></tr>
          ))}</tbody></table>
        )}
      </Panel>
    </>
  )
}

function Cases() {
  const { can } = useAuth()
  const list = useApi<any[]>('/cases')
  const [open, setOpen] = useState<number | null>(null)
  const [nc, setNc] = useState(false)
  const [f, setF] = useState({ title: '', summary: '', entities: '' })
  const create = useAction(() => api.post('/cases', { title: f.title, summary: f.summary, kind: 'investigation', entities: f.entities.split(/\n/).map((l) => l.trim()).filter(Boolean).map((l) => { const [type, ...v] = l.split(':'); return { type, value: v.join(':') } }) }))
  return (
    <>
      <div className="flex justify-between mb-3"><Note>A case is the investigation blackboard: entities, linked events, and findings labelled as fact, hypothesis or confirmed.</Note>{can('soc:write') && <button className="btn-primary ml-3" onClick={() => setNc(true)}>New case</button>}</div>
      <ErrorBox error={list.error} />
      <Panel bodyClass="p-0">
        {!list.data?.length ? <Empty>No cases.</Empty> : (
          <table className="tbl"><thead><tr><th>ID</th><th>Title</th><th>Kind</th><th>Status</th><th>Entities</th><th>Findings</th><th>Updated</th></tr></thead><tbody>{list.data.map((c) => (
            <tr key={c.id} className="cursor-pointer" onClick={() => setOpen(c.id)}><td className="mono">#{c.id}</td><td>{c.title} <Demo on={c.is_demo} /></td><td>{c.kind}</td><td><Status s={c.status} /></td><td>{c.entities?.length}</td><td>{c.findings?.length}</td><td className="text-[11.5px] text-graphite-400">{ago(c.updated_at)}</td></tr>
          ))}</tbody></table>
        )}
      </Panel>
      <Modal open={nc} onClose={() => setNc(false)} title="New investigation case">
        <div className="space-y-3">
          <Field label="Title"><input className="input" value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /></Field>
          <Field label="Summary"><textarea className="input" rows={3} value={f.summary} onChange={(e) => setF({ ...f, summary: e.target.value })} /></Field>
          <Field label="Entities, one per line as type:value"><textarea className="input mono" rows={3} placeholder={'host:ws-03\nip:198.51.100.21'} value={f.entities} onChange={(e) => setF({ ...f, entities: e.target.value })} /></Field>
          <ErrorBox error={create.error} />
          <div className="flex justify-end"><Busy busy={create.busy} className="btn-primary" onClick={async () => { if (await create.run()) { setNc(false); list.reload() } }}>Create</Busy></div>
        </div>
      </Modal>
      <CaseDetail id={open} onClose={() => setOpen(null)} onChanged={list.reload} />
    </>
  )
}

function CaseDetail({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const q = useApi<any>(id ? `/cases/${id}` : null)
  const [fd, setFd] = useState({ text: '', kind: 'hypothesis', confidence: 50 })
  const [ent, setEnt] = useState('')
  const [evs, setEvs] = useState('')
  const addF = useAction(() => api.post(`/cases/${id}/findings`, { ...fd, refs: [] }))
  const addE = useAction(() => { const [type, ...v] = ent.split(':'); return api.post(`/cases/${id}/entities`, { type, value: v.join(':') }) })
  const addEv = useAction(() => api.post(`/cases/${id}/events`, { event_ids: evs.split(/[\s,]+/).filter(Boolean).map(Number) }))
  const c = q.data
  const after = async (p: Promise<unknown>) => { if (await p) { q.reload(); onChanged() } }
  return (
    <Modal open={!!id} onClose={onClose} title={c ? `Case #${c.id}: ${c.title}` : 'Case'} wide>
      <ErrorBox error={q.error || addF.error || addE.error || addEv.error} />
      {c && (
        <div className="grid md:grid-cols-2 gap-4">
          <div className="space-y-3">
            <p className="text-graphite-200">{c.summary}</p>
            <div className="label">Entities</div>
            <div className="flex flex-wrap gap-1">{c.entities.map((e: any, i: number) => <Badge key={i} tone="cyan">{e.type}:{e.value}</Badge>)}</div>
            {can('soc:write') && <div className="flex gap-2"><input className="input mono" placeholder="type:value" value={ent} onChange={(e) => setEnt(e.target.value)} /><button className="btn-ghost" onClick={() => after(addE.run())}>Add</button></div>}
            <div className="label">Linked events ({c.event_ids?.length ?? 0})</div>
            {can('soc:write') && <div className="flex gap-2"><input className="input mono" placeholder="event IDs, comma separated" value={evs} onChange={(e) => setEvs(e.target.value)} /><button className="btn-ghost" onClick={() => after(addEv.run())}>Link</button></div>}
            <div className="label">Timeline ({c.timeline?.length ?? 0} events from entities and links)</div>
            <div className="max-h-72 overflow-auto border border-graphite-800 rounded-md">{(c.timeline || []).slice(0, 300).map((e: any) => (
              <div key={e.id} className="px-2 py-1 border-b border-graphite-800 text-[11.5px]"><span className="text-graphite-400">{fmtDate(e.ts)} {e.host}</span> <span className="mono">{e.summary}</span></div>
            ))}</div>
            {c.evidence?.length > 0 && <><div className="label">Evidence</div>{c.evidence.map((x: any) => <div key={x.id} className="mono text-[11.5px]">#{x.id} {x.filename} {x.sha256?.slice(0, 16)}</div>)}</>}
          </div>
          <div className="space-y-3">
            <div className="label">Findings</div>
            {!c.findings.length && <Empty>No findings yet.</Empty>}
            {c.findings.map((x: any, i: number) => (
              <div key={i} className="rounded-md border border-graphite-700 p-2"><div className="flex gap-2 items-center"><Status s={x.kind} /><span className="text-[11px] text-graphite-400">confidence {x.confidence} · {x.by} · {ago(x.ts)}</span></div><div className="mt-1 text-graphite-100">{x.text}</div></div>
            ))}
            {can('soc:write') && (
              <div className="space-y-2 border-t border-graphite-800 pt-3">
                <textarea className="input" rows={2} placeholder="Finding" value={fd.text} onChange={(e) => setFd({ ...fd, text: e.target.value })} />
                <div className="flex gap-2">
                  <select className="input" value={fd.kind} onChange={(e) => setFd({ ...fd, kind: e.target.value })}><option value="fact">fact (observed)</option><option value="hypothesis">hypothesis</option><option value="confirmed">confirmed</option></select>
                  <input className="input w-24" type="number" min={0} max={100} value={fd.confidence} onChange={(e) => setFd({ ...fd, confidence: Number(e.target.value) })} />
                  <button className="btn-primary" onClick={() => after(addF.run())}>Add finding</button>
                </div>
              </div>
            )}
          </div>
          {c.graph?.nodes?.length > 0 && <div className="md:col-span-2"><EntityGraph nodes={c.graph.nodes} edges={c.graph.edges} height={380} /></div>}
        </div>
      )}
    </Modal>
  )
}

function Ingest() {
  const [fmt, setFmt] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [text, setText] = useState('')
  const a = useAction(async () => {
    const body = file ? await file.text() : text
    const r = await fetch(`/api/events/ingest${qs({ fmt })}`, { method: 'POST', headers: { authorization: `Bearer ${JSON.parse(sessionStorage.getItem('onx.session') || '{}').access}`, 'content-type': 'application/json' }, body })
    const d = await r.json().catch(() => ({}))
    if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : JSON.stringify(d.detail ?? d))
    return d
  })
  return (
    <div className="grid md:grid-cols-[1fr_340px] gap-4">
      <Panel title="Events payload">
        <textarea className="input mono h-72" value={text} onChange={(e) => setText(e.target.value)} placeholder='JSON array, JSON lines or CEF lines. Example: [{"ts":"2026-12-01T10:00:00Z","host":"ws-01","category":"process","process_name":"powershell.exe","command_line":"..."}]' />
        <div className="flex items-center gap-3 mt-3"><span className="text-graphite-400 text-[12px]">or file:</span><input type="file" onChange={(e) => setFile(e.target.files?.[0] || null)} className="text-[12.5px]" /></div>
      </Panel>
      <Panel title="Ingest">
        <div className="space-y-3">
          <Field label="Format"><select className="input" value={fmt} onChange={(e) => setFmt(e.target.value)}><option value="">auto-detect</option>{['onx', 'sysmon', 'windows', 'defender', 'sentinel', 'cloudtrail', 'zeek', 'cef'].map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Busy busy={a.busy} className="btn-primary w-full" onClick={() => a.run()}><Upload size={14} />Ingest</Busy>
          <p className="text-[11.5px] text-graphite-400">Events are normalised, stored, matched against active IOCs and production detection rules. Resulting alerts appear in the queue.</p>
          <ErrorBox error={a.error} />{a.result && <Json value={a.result} />}
        </div>
      </Panel>
    </div>
  )
}
