import { Background, Controls, MarkerType, Position, ReactFlow, type Edge, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Pause, Play, Plus, RotateCcw, Square } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Badge, Busy, Demo, Empty, ErrorBox, Field, Json, KV, Modal, Note, PageHeader, Panel, Status } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'
import { RunTrace } from './AgentCenter'

const TASK_COL: Record<string, string> = { done: '#2ecc8f', pending: '#3a4452', running: '#22d3ee', succeeded: '#2ecc8f', failed: '#ff3b5c', awaiting_approval: '#ff7a1a', skipped: '#5b6676', blocked: '#ff3b5c', rejected: '#ff3b5c' }
const INPUT_HINTS: Record<string, Record<string, unknown>> = {
  threat_intel: { text: 'paste report text with IOCs here', days: 7 }, soc_triage: { days: 7 }, hunt: { days: 7 }, vuln_assessment: { days: 30 },
  pentest: { web_targets: ['https://app.lab.example'] }, forensics: { host: 'ws-03', days: 7 },
}

export default function Autonomous() {
  const { can } = useAuth()
  const [sp, setSp] = useSearchParams()
  const list = useApi<any[]>('/missions', { refreshOn: ['missions'] })
  const [nw, setNw] = useState(false)
  // without an id in the URL, open the most recent item instead of an empty panel
  const id = sp.get('id') ?? (list.data?.length ? String(list.data[0].id) : null)
  return (
    <div>
      <PageHeader title="Autonomous Operations" subtitle="Multi-agent missions planned from templates. Agents share a blackboard of facts and hypotheses; tasks run in dependency order; high-impact tasks and every task in assisted mode wait for approval."
        actions={can('missions:write') && <button className="btn-primary" onClick={() => setNw(true)}><Plus size={14} />New mission</button>} />
      <ErrorBox error={list.error} />
      <div className="grid xl:grid-cols-[380px_1fr] gap-4">
        <Panel title="Missions" bodyClass="p-0 max-h-[760px] overflow-auto">
          {!list.data?.length ? <Empty>No missions yet.</Empty> : list.data.map((m) => {
            const done = m.tasks_done ?? 0
            const total = m.tasks_total ?? m.plan?.length ?? 0
            return (
              <button key={m.id} onClick={() => setSp({ id: String(m.id) })} className={`w-full text-left px-4 py-3 border-b border-graphite-800 hover:bg-graphite-800/50 ${String(m.id) === id ? 'bg-volt-500/10 border-l-2 border-l-cyan-400' : ''}`}>
                <div className="flex justify-between gap-2"><span className="text-graphite-100">{m.name} <Demo on={m.is_demo} /></span><Status s={m.status} /></div>
                <div className="text-[11.5px] text-graphite-400 mt-0.5">{m.mission_type} · {m.autonomy} · {done}/{total} tasks · {ago(m.created_at)}</div>
                <div className="h-1 mt-2 bg-graphite-700 rounded overflow-hidden"><div className="h-full bg-cyan-400" style={{ width: `${total ? (done / total) * 100 : 0}%` }} /></div>
              </button>
            )
          })}
        </Panel>
        {id ? <MissionDetail id={Number(id)} onChanged={list.reload} /> : <Panel><Empty>Select or create a mission.</Empty></Panel>}
      </div>
      <NewMission open={nw} onClose={() => setNw(false)} onDone={(mid) => { setNw(false); list.reload(); setSp({ id: String(mid) }) }} />
    </div>
  )
}

function NewMission({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (id: number) => void }) {
  const tpl = useApi<Record<string, any[]>>(open ? '/missions/templates' : null)
  const eng = useApi<any[]>(open ? '/engagements' : null)
  const [f, setF] = useState({ name: '', objective: '', mission_type: 'soc_triage', engagement_id: '', autonomy: 'supervised', token_budget: 60000 })
  const [inputs, setInputs] = useState(JSON.stringify(INPUT_HINTS.soc_triage, null, 2))
  const a = useAction(async () => {
    let inp: unknown
    try { inp = JSON.parse(inputs || '{}') } catch { throw new Error('Inputs must be valid JSON') }
    return api.post('/missions', { ...f, engagement_id: f.engagement_id ? Number(f.engagement_id) : null, inputs: inp })
  })
  const steps = tpl.data?.[f.mission_type] ?? []
  return (
    <Modal open={open} onClose={onClose} title="Plan a mission" wide>
      <div className="grid md:grid-cols-2 gap-4">
        <div className="space-y-3">
          <Field label="Name"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Objective"><textarea className="input" rows={2} value={f.objective} onChange={(e) => setF({ ...f, objective: e.target.value })} /></Field>
          <div className="grid grid-cols-2 gap-2">
            <Field label="Template"><select className="input" value={f.mission_type} onChange={(e) => { setF({ ...f, mission_type: e.target.value }); setInputs(JSON.stringify(INPUT_HINTS[e.target.value] ?? {}, null, 2)) }}>{Object.keys(tpl.data ?? {}).map((k) => <option key={k}>{k}</option>)}</select></Field>
            <Field label="Autonomy"><select className="input" value={f.autonomy} onChange={(e) => setF({ ...f, autonomy: e.target.value })}><option value="assisted">assisted (approve every task)</option><option value="supervised">supervised (approve high impact)</option><option value="autonomous">autonomous (high impact still approved)</option></select></Field>
          </div>
          <Field label="Engagement (required for offensive templates)"><select className="input" value={f.engagement_id} onChange={(e) => setF({ ...f, engagement_id: e.target.value })}><option value="">none</option>{eng.data?.map((x) => <option key={x.id} value={x.id}>{x.name} ({x.status})</option>)}</select></Field>
          <Field label="Inputs (JSON)"><textarea className="input mono h-28" value={inputs} onChange={(e) => setInputs(e.target.value)} /></Field>
          <Field label="LLM token budget"><input className="input" type="number" value={f.token_budget} onChange={(e) => setF({ ...f, token_budget: Number(e.target.value) })} /></Field>
          <ErrorBox error={a.error} />
          <Busy busy={a.busy} className="btn-primary" onClick={async () => { const r: any = await a.run(); if (r) onDone(r.id) }}>Create plan</Busy>
        </div>
        <div><div className="label">Template plan</div>
          {steps.map((s) => <div key={s.seq} className="flex items-center gap-2 py-1.5 border-b border-graphite-800 text-[12.5px]"><span className="mono text-graphite-400 w-5">{s.seq}</span><span className="flex-1">{s.title}</span><Badge tone="blue">{s.agent}</Badge><Badge tone={s.impact === 'high' || s.impact === 'critical' ? 'orange' : 'grey'}>{s.impact}</Badge>{s.depends_on.length > 0 && <span className="text-[11px] text-graphite-400">after {s.depends_on.join(',')}</span>}</div>)}
        </div>
      </div>
    </Modal>
  )
}

function MissionDetail({ id, onChanged }: { id: number; onChanged: () => void }) {
  const { can } = useAuth()
  const q = useApi<any>(`/missions/${id}`, { refreshOn: ['missions', 'agents', 'approvals'] })
  const act = useAction((action: string) => api.post(`/missions/${id}/action`, { action }))
  const [task, setTask] = useState<any | null>(null)
  const m = q.data
  useEffect(() => { setTask(null) }, [id])
  const graph = useMemo(() => {
    if (!m) return { nodes: [] as Node[], edges: [] as Edge[] }
    const level: Record<number, number> = {}
    const bySeq: Record<number, any> = {}
    m.tasks.forEach((t: any) => { bySeq[t.seq] = t })
    const lv = (s: number): number => level[s] ??= (bySeq[s]?.depends_on?.length ? Math.max(...bySeq[s].depends_on.map(lv)) + 1 : 0)
    m.tasks.forEach((t: any) => lv(t.seq))
    const rows: Record<number, number> = {}
    const nodes: Node[] = m.tasks.map((t: any) => {
      const l = level[t.seq]; const r = rows[l] = (rows[l] ?? -1) + 1
      return { id: String(t.seq), position: { x: l * 250, y: r * 92 }, sourcePosition: Position.Right, targetPosition: Position.Left, data: { label: <div className="text-left"><div className="text-[10px] uppercase tracking-wider" style={{ color: TASK_COL[t.status] }}>{t.status.replace('_', ' ')}</div><div className="text-[11.5px] leading-snug">{t.title}</div><div className="text-[10px] text-graphite-400">{t.agent}</div></div>, raw: t },
        style: { background: '#0f131a', color: '#dfe4ea', border: `1px solid ${TASK_COL[t.status] ?? '#3a4452'}`, borderRadius: 6, width: 210, padding: 8 } }
    })
    const edges: Edge[] = m.tasks.flatMap((t: any) => t.depends_on.map((d: number) => ({ id: `${d}-${t.seq}`, source: String(d), target: String(t.seq), animated: t.status === 'running', markerEnd: { type: MarkerType.ArrowClosed, color: '#5b6676' }, style: { stroke: '#5b6676' } })))
    return { nodes, edges }
  }, [m])
  if (!m) return <Panel>{q.error ? <ErrorBox error={q.error} /> : <Empty>Loading…</Empty>}</Panel>
  const running = ['running', 'awaiting_approval'].includes(m.status)
  return (
    <div className="space-y-4">
      <Panel title={<span className="normal-case tracking-normal text-[13px] text-white">{m.name}</span>} actions={can('missions:execute') && (
        <div className="flex gap-1.5">
          {['planned', 'paused'].includes(m.status) && <Busy busy={act.busy} className="btn-primary" onClick={async () => { await act.run(m.status === 'paused' ? 'resume' : 'start'); q.reload(); onChanged() }}><Play size={13} />{m.status === 'paused' ? 'Resume' : 'Start'}</Busy>}
          {running && <button className="btn-ghost" onClick={async () => { await act.run('pause'); q.reload(); onChanged() }}><Pause size={13} />Pause</button>}
          {['failed', 'completed', 'running', 'paused'].includes(m.status) && m.tasks.some((t: any) => ['failed', 'skipped', 'blocked'].includes(t.status)) && <button className="btn-ghost" onClick={async () => { await act.run('retry_failed'); q.reload() }}><RotateCcw size={13} />Retry failed</button>}
          {!['completed', 'cancelled'].includes(m.status) && <button className="btn-ghost" onClick={async () => { await act.run('cancel'); q.reload(); onChanged() }}><Square size={13} />Cancel</button>}
        </div>
      )}>
        <ErrorBox error={act.error} />
        <div className="grid md:grid-cols-2 gap-4">
          <KV items={[['Status', <Status key="s" s={m.status} />], ['Template', m.mission_type], ['Autonomy', m.autonomy], ['Engagement', m.engagement_id ? `#${m.engagement_id}` : 'none'], ['Created by', m.created_by],
            ['Started', fmtDate(m.started_at)], ['Finished', fmtDate(m.finished_at)], ['LLM tokens', `${m.tokens_used} / ${m.token_budget}`]]} />
          <div><div className="label">Objective</div><p className="text-graphite-200">{m.objective}</p>{m.summary && <><div className="label mt-3">Summary</div><p className="text-graphite-200 whitespace-pre-wrap">{m.summary}</p></>}</div>
        </div>
        {m.status === 'awaiting_approval' && <div className="mt-3"><Note tone="orange">A task is waiting for a human decision. Approve it from the approval queue (a different user from the requester must decide).</Note></div>}
      </Panel>
      <Panel title="Plan (dependency graph)" bodyClass="p-2">
        <div className="h-[300px] rounded-md border border-graphite-800"><ReactFlow nodes={graph.nodes} edges={graph.edges} fitView nodesDraggable={false} nodesConnectable={false} onNodeClick={(_, n) => setTask(n.data.raw)} proOptions={{ hideAttribution: true }}><Background color="#1c222c" gap={24} /><Controls showInteractive={false} /></ReactFlow></div>
      </Panel>
      <div className="grid xl:grid-cols-2 gap-4">
        <Panel title="Blackboard (shared facts)" bodyClass="p-0 max-h-[420px] overflow-auto">
          {!m.facts?.length ? <Empty>No facts recorded yet.</Empty> : m.facts.map((f: any) => (
            <div key={f.id} className="px-3 py-2 border-b border-graphite-800"><div className="flex items-center gap-2 text-[11px]"><Status s={f.kind} /><span className="text-cyan-400">{f.agent}</span><span className="mono text-graphite-300">{f.key}</span><span className="text-graphite-400 ml-auto">conf {f.confidence} · {ago(f.ts)}</span></div><div className="mono text-[11px] text-graphite-200 mt-1 break-all">{JSON.stringify(f.value).slice(0, 400)}</div></div>
          ))}
        </Panel>
        <Panel title={task ? `Task ${task.seq}: ${task.title}` : 'Task detail'}>
          {task ? (
            <div className="space-y-2">
              <KV items={[['Agent / action', `${task.agent} / ${task.action}`], ['Status', <Status key="s" s={task.status} />], ['Attempts', `${task.attempts} / ${task.max_attempts}`], ['Approval', task.approval_id ? `#${task.approval_id}` : ''], ['Error', task.error]]} />
              <div className="label">Params</div><Json value={task.params} />
              {Object.keys(task.result || {}).length > 0 && <><div className="label">Result</div><Json value={task.result} /></>}
              {m.runs?.filter((r: any) => r.task_id === task.id).map((r: any) => <RunTrace key={r.id} run={r} />)}
            </div>
          ) : <Empty>Select a task in the graph.</Empty>}
        </Panel>
      </div>
    </div>
  )
}
