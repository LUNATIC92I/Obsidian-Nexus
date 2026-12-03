import { Plus, Send } from 'lucide-react'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { EntityGraph } from '../components/EntityGraph'
import { Badge, Busy, Demo, Empty, ErrorBox, Field, KV, Mitre, Modal, Note, PageHeader, Panel, Sev, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

const FLOW = ['open', 'investigating', 'contained', 'eradicated', 'recovered', 'closed']

export default function Incidents() {
  const { can } = useAuth()
  const [sp, setSp] = useSearchParams()
  const [status, setStatus] = useState('')
  const list = useApi<any[]>(`/incidents${qs({ status, limit: 300 })}`, { refreshOn: ['alerts'] })
  const [nw, setNw] = useState(false)
  const openId = sp.get('id')
  return (
    <div>
      <PageHeader title="Incident Management" subtitle="Incident lifecycle (open, investigating, contained, eradicated, recovered, closed) with linked alerts, timeline, entity graph, notes and tasks."
        actions={can('incidents:write') && <button className="btn-primary" onClick={() => setNw(true)}><Plus size={14} />New incident</button>} />
      <div className="flex gap-1 mb-3 flex-wrap">{['', ...FLOW].map((s) => <button key={s} className={s === status ? 'btn-primary' : 'btn-ghost'} onClick={() => setStatus(s)}>{s || 'all'}</button>)}</div>
      <ErrorBox error={list.error} />
      <Panel bodyClass="p-0">
        {!list.data?.length ? <Empty>No incidents.</Empty> : (
          <table className="tbl"><thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Category</th><th>Status</th><th>Alerts</th><th>Assigned</th><th>Detected</th><th>Updated</th></tr></thead><tbody>{list.data.map((i) => (
            <tr key={i.id} className="cursor-pointer" onClick={() => setSp({ id: String(i.id) })}>
              <td className="mono">#{i.id}</td><td><Sev s={i.severity} /></td><td>{i.title} <Demo on={i.is_demo} /></td><td className="text-[12px]">{i.category}</td><td><Status s={i.status} /></td>
              <td className="tabular-nums">{i.alert_count}</td><td className="text-[12px]">{i.assigned_to}</td><td className="text-[11.5px]">{fmtDate(i.detected_at)}</td><td className="text-[11.5px] text-graphite-400">{ago(i.updated_at)}</td>
            </tr>
          ))}</tbody></table>
        )}
      </Panel>
      <NewIncident open={nw} onClose={() => setNw(false)} onDone={(id) => { setNw(false); list.reload(); setSp({ id: String(id) }) }} />
      <IncidentDetail id={openId ? Number(openId) : null} onClose={() => setSp({})} onChanged={list.reload} />
    </div>
  )
}

function NewIncident({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (id: number) => void }) {
  const [f, setF] = useState({ title: '', severity: 'medium', description: '', category: '', assigned_to: '' })
  const a = useAction(() => api.post('/incidents', f))
  return (
    <Modal open={open} onClose={onClose} title="New incident">
      <div className="grid grid-cols-2 gap-3">
        <Field label="Title" className="col-span-2"><input className="input" value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /></Field>
        <Field label="Severity"><select className="input" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}>{['critical', 'high', 'medium', 'low'].map((s) => <option key={s}>{s}</option>)}</select></Field>
        <Field label="Category"><input className="input" placeholder="malware, phishing, credential_access" value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })} /></Field>
        <Field label="Assigned to" className="col-span-2"><input className="input" value={f.assigned_to} onChange={(e) => setF({ ...f, assigned_to: e.target.value })} /></Field>
        <Field label="Description" className="col-span-2"><textarea className="input" rows={3} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      </div>
      <div className="mt-3"><ErrorBox error={a.error} /></div>
      <div className="flex justify-end mt-3"><Busy busy={a.busy} className="btn-primary" onClick={async () => { const r: any = await a.run(); if (r) onDone(r.id) }}>Create</Busy></div>
    </Modal>
  )
}

function IncidentDetail({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const q = useApi<any>(id ? `/incidents/${id}` : null, { refreshOn: ['alerts'] })
  const [tab, setTab] = useState<'summary' | 'timeline' | 'graph' | 'alerts' | 'notes'>('summary')
  const [note, setNote] = useState('')
  const [noteKind, setNoteKind] = useState('note')
  const [task, setTask] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [pushMsg, setPushMsg] = useState<string | null>(null)
  const i = q.data
  const act = async (fn: () => Promise<unknown>) => { setErr(null); try { await fn(); q.reload(); onChanged() } catch (e) { setErr((e as Error).message) } }
  return (
    <Modal open={!!id} onClose={onClose} title={i ? <span>Incident #{i.id}: {i.title} <Demo on={i.is_demo} /></span> : 'Incident'} wide>
      <ErrorBox error={q.error || err} />
      {i && (
        <>
          <div className="flex items-center gap-1 mb-4 overflow-x-auto">
            {FLOW.map((s, n) => (
              <div key={s} className="flex items-center">
                <span className={`px-2 py-1 rounded text-[11.5px] border ${s === i.status ? 'border-cyan-400 text-white bg-cyan-400/10' : FLOW.indexOf(i.status) > n ? 'border-graphite-600 text-graphite-300' : 'border-graphite-800 text-graphite-500'}`}>{s}</span>
                {n < FLOW.length - 1 && <span className="w-4 h-px bg-graphite-700" />}
              </div>
            ))}
            <div className="flex-1" />
            {can('incidents:write') && i.allowed_transitions.map((s: string) => <button key={s} className="btn-ghost" onClick={() => act(() => api.patch(`/incidents/${i.id}`, { status: s }))}>move to {s}</button>)}
          </div>
          <Tabs value={tab} onChange={setTab} tabs={[{ key: 'summary', label: 'Summary' }, { key: 'timeline', label: `Timeline (${i.timeline.length})` }, { key: 'graph', label: 'Entity graph' }, { key: 'alerts', label: `Alerts (${i.alerts.length})` }, { key: 'notes', label: `Notes & tasks` }]} />
          {tab === 'summary' && (
            <div className="grid md:grid-cols-2 gap-4">
              <KV items={[['Severity', <Sev key="s" s={i.severity} />], ['Status', <Status key="st" s={i.status} />], ['Category', i.category], ['Assigned to', i.assigned_to],
                ['First activity', fmtDate(i.first_activity_at)], ['Detected', fmtDate(i.detected_at)], ['Contained', fmtDate(i.contained_at)], ['Resolved', fmtDate(i.resolved_at)],
                ['Affected assets', i.affected_assets?.join(', ')], ['Techniques', <Mitre key="m" ids={i.mitre_techniques} />]]} />
              <div className="space-y-3">
                <p className="text-graphite-200 whitespace-pre-wrap">{i.description || 'No description.'}</p>
                {i.techniques?.length > 0 && <div><div className="label">ATT&CK context</div>{i.techniques.map((t: any) => t && <div key={t.id} className="text-[12px]"><span className="mono text-volt-300">{t.id}</span> {t.name} <span className="text-graphite-400">({t.tactics?.join(', ')})</span></div>)}</div>}
                {can('incidents:write') && <div className="flex gap-2"><select className="input w-36" defaultValue={i.severity} onChange={(e) => act(() => api.patch(`/incidents/${i.id}`, { severity: e.target.value }))}>{['critical', 'high', 'medium', 'low'].map((s) => <option key={s}>{s}</option>)}</select>
                  <input className="input" placeholder="assign to" defaultValue={i.assigned_to || ''} onBlur={(e) => e.target.value !== (i.assigned_to || '') && act(() => api.patch(`/incidents/${i.id}`, { assigned_to: e.target.value }))} /></div>}
                {can('integrations:execute') && (
                  <div className="flex items-center gap-2">
                    <button className="btn-ghost" onClick={async () => { setPushMsg(null); setErr(null); try { setPushMsg(JSON.stringify(await api.post(`/incidents/${i.id}/push/thehive`))) } catch (e) { setErr((e as Error).message) } }}><Send size={14} />Push to TheHive</button>
                    <span className="text-[11px] text-graphite-400">requires the TheHive connector to be configured and enabled</span>
                  </div>
                )}
                {pushMsg && <Note>{pushMsg}</Note>}
              </div>
            </div>
          )}
          {tab === 'timeline' && (i.timeline.length ? (
            <div className="max-h-[520px] overflow-auto"><table className="tbl"><tbody>{i.timeline.map((e: any) => <tr key={e.id}><td className="whitespace-nowrap text-[11.5px]">{fmtDate(e.ts)}</td><td className="text-[12px]">{e.host}</td><td className="text-[12px]">{e.user}</td><td className="text-[12px]">{e.source}/{e.category}</td><td className="mono text-[11.5px] break-all">{e.summary}</td></tr>)}</tbody></table></div>
          ) : <Empty>No events linked through alerts.</Empty>)}
          {tab === 'graph' && (i.graph?.nodes?.length ? <EntityGraph nodes={i.graph.nodes} edges={i.graph.edges} /> : <Empty>No entities.</Empty>)}
          {tab === 'alerts' && (i.alerts.length ? (
            <table className="tbl"><tbody>{i.alerts.map((a: any) => <tr key={a.id}><td><Sev s={a.severity} /></td><td><Link className="hover:text-cyan-300" to={`/soc?alert=${a.id}`}>{a.title}</Link></td><td className="text-[12px]">{a.host}</td><td><Mitre ids={a.mitre_techniques} /></td><td><Status s={a.status} /></td></tr>)}</tbody></table>
          ) : <Empty>No linked alerts. Escalate alerts from the SOC queue.</Empty>)}
          {tab === 'notes' && (
            <div className="grid md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <div className="label">Notes</div>
                {i.notes.map((n: any, k: number) => <div key={k} className="rounded-md border border-graphite-700 p-2"><div className="text-[11px] text-graphite-400"><Badge>{n.kind}</Badge> {n.by} · {fmtDate(n.ts)}</div><div className="mt-1 whitespace-pre-wrap">{n.text}</div></div>)}
                {can('incidents:write') && <div className="space-y-2"><textarea className="input" rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Observation, action taken, decision" />
                  <div className="flex gap-2"><select className="input w-40" value={noteKind} onChange={(e) => setNoteKind(e.target.value)}>{['note', 'action', 'decision', 'evidence'].map((k) => <option key={k}>{k}</option>)}</select><button className="btn-primary" disabled={!note} onClick={() => act(async () => { await api.post(`/incidents/${i.id}/notes`, { text: note, kind: noteKind }); setNote('') })}>Add note</button></div></div>}
              </div>
              <div className="space-y-2">
                <div className="label">Response tasks</div>
                {i.tasks.map((t: any) => (
                  <label key={t.id} className="flex items-center gap-2 py-1"><input type="checkbox" checked={t.done} disabled={!can('incidents:write')} onChange={() => act(() => api.patch(`/incidents/${i.id}/tasks/${t.id}`, { title: t.title, done: !t.done }))} /><span className={t.done ? 'line-through text-graphite-400' : ''}>{t.title}</span></label>
                ))}
                {can('incidents:write') && <div className="flex gap-2"><input className="input" value={task} onChange={(e) => setTask(e.target.value)} placeholder="Isolate host, reset credentials..." /><button className="btn-primary" disabled={!task} onClick={() => act(async () => { await api.post(`/incidents/${i.id}/tasks`, { title: task, done: false }); setTask('') })}>Add</button></div>}
              </div>
            </div>
          )}
        </>
      )}
    </Modal>
  )
}
