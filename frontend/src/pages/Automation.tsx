import { Background, Controls, Handle, MarkerType, MiniMap, Position, ReactFlow, addEdge, useEdgesState, useNodesState, type Connection, type Edge, type Node, type NodeProps } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { CheckSquare, Flag, GitFork, Play, Plus, Save, ShieldQuestion, Trash2, Zap } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { Badge, Busy, Demo, Empty, ErrorBox, Field, Json, Modal, Note, PageHeader, Panel, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

const box = (_color: string, selected?: boolean) => `rounded-md border px-3 py-2 text-[11.5px] min-w-[170px] bg-graphite-900 ${selected ? 'ring-1 ring-cyan-400' : ''}`
const H = { width: 8, height: 8, background: '#5b6676', border: 'none' }

function TriggerNode({ data, selected }: NodeProps) {
  return <div className={box('#22d3ee', selected)} style={{ borderColor: '#22d3ee' }}><div className="flex items-center gap-1 text-cyan-300 uppercase tracking-wider text-[9.5px]"><Zap size={11} />trigger</div><div>{String(data.label ?? 'trigger')}</div><Handle type="source" position={Position.Right} style={H} /></div>
}
function ActionNode({ data, selected }: NodeProps) {
  return <div className={box('#2f7bff', selected)} style={{ borderColor: '#2f7bff' }}><Handle type="target" position={Position.Left} style={H} /><div className="flex items-center gap-1 text-volt-300 uppercase tracking-wider text-[9.5px]"><CheckSquare size={11} />action</div><div className="mono">{String(data.action ?? 'choose action')}</div>{!!data.continue_on_error && <div className="text-[9.5px] text-graphite-400">continue on error</div>}<Handle type="source" position={Position.Right} style={H} /></div>
}
function ConditionNode({ data, selected }: NodeProps) {
  return (
    <div className={box('#f5c542', selected)} style={{ borderColor: '#f5c542' }}><Handle type="target" position={Position.Left} style={H} />
      <div className="flex items-center gap-1 text-[#f5c542] uppercase tracking-wider text-[9.5px]"><GitFork size={11} />condition</div>
      <div className="mono">{String(data.field ?? '?')} {String(data.op ?? '==')} {JSON.stringify(data.value ?? '')}</div>
      <div className="flex justify-between text-[9.5px] mt-1 text-graphite-400"><span /><span>true ▸</span></div><div className="flex justify-end text-[9.5px] text-graphite-400">false ▸</div>
      <Handle id="true" type="source" position={Position.Right} style={{ ...H, top: '45%', background: '#2ecc8f' }} />
      <Handle id="false" type="source" position={Position.Right} style={{ ...H, top: '80%', background: '#ff3b5c' }} />
    </div>
  )
}
function ApprovalNode({ data, selected }: NodeProps) {
  return <div className={box('#ff7a1a', selected)} style={{ borderColor: '#ff7a1a' }}><Handle type="target" position={Position.Left} style={H} /><div className="flex items-center gap-1 text-flare-400 uppercase tracking-wider text-[9.5px]"><ShieldQuestion size={11} />human approval</div><div>{String(data.message ?? 'approval required')}</div><Handle type="source" position={Position.Right} style={H} /></div>
}
function EndNode({ selected }: NodeProps) {
  return <div className={box('#5b6676', selected)} style={{ borderColor: '#5b6676', minWidth: 80 }}><Handle type="target" position={Position.Left} style={H} /><div className="flex items-center gap-1 text-graphite-300 uppercase tracking-wider text-[9.5px]"><Flag size={11} />end</div></div>
}
const nodeTypes = { trigger: TriggerNode, action: ActionNode, condition: ConditionNode, approval: ApprovalNode, end: EndNode }

export default function Automation() {
  const { can } = useAuth()
  const list = useApi<any[]>('/automation/workflows', { refreshOn: ['workflows'] })
  const [sel, setSel] = useState<any | null>(null)
  const [tab, setTab] = useState<'editor' | 'runs'>('editor')
  const first = list.data?.[0]
  useEffect(() => { if (!sel && first) setSel(first) }, [sel, first])
  const blank = { name: 'New workflow', description: '', trigger: { type: 'manual', filter: {} }, enabled: false, graph: { nodes: [{ id: 't', type: 'trigger', position: { x: 60, y: 120 }, data: { label: 'manual' } }, { id: 'end', type: 'end', position: { x: 420, y: 120 }, data: {} }], edges: [] } }
  return (
    <div>
      <PageHeader title="Automation Workflows" subtitle="SOAR-style playbooks drawn as graphs. Triggers (alerts, IOC sightings, new vulnerabilities, incidents, manual), conditions, platform actions and human approval gates. Every step is logged."
        actions={can('automation:write') && <button className="btn-primary" onClick={() => { setSel(blank); setTab('editor') }}><Plus size={14} />New workflow</button>} />
      <ErrorBox error={list.error} />
      <div className="grid xl:grid-cols-[300px_1fr] gap-4">
        <Panel title="Workflows" bodyClass="p-0">
          {!list.data?.length ? <Empty>No workflows.</Empty> : list.data.map((w) => (
            <button key={w.id} onClick={() => setSel(w)} className={`w-full text-left px-3 py-2.5 border-b border-graphite-800 hover:bg-graphite-800/50 ${sel?.id === w.id ? 'bg-volt-500/10' : ''}`}>
              <div className="flex justify-between gap-2"><span>{w.name} <Demo on={w.is_demo} /></span>{w.enabled ? <Badge tone="green">enabled</Badge> : <Badge>disabled</Badge>}</div>
              <div className="text-[11px] text-graphite-400">trigger {w.trigger?.type} · v{w.version}</div>
            </button>
          ))}
        </Panel>
        <div>
          <Tabs value={tab} onChange={setTab} tabs={[{ key: 'editor', label: 'Editor' }, { key: 'runs', label: 'Runs' }]} />
          {tab === 'editor' ? (sel ? <Editor key={sel.id ?? 'new'} wf={sel} onSaved={(w) => { list.reload(); setSel(w) }} onDeleted={() => { list.reload(); setSel(null) }} /> : <Panel><Empty>Select a workflow or create one.</Empty></Panel>) : <Runs workflowId={sel?.id} />}
        </div>
      </div>
    </div>
  )
}

function Editor({ wf, onSaved, onDeleted }: { wf: any; onSaved: (w: any) => void; onDeleted: () => void }) {
  const { can } = useAuth()
  const cat = useApi<any>('/automation/catalog')
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>(wf.graph.nodes)
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(wf.graph.edges.map((e: any) => ({ ...e, markerEnd: { type: MarkerType.ArrowClosed }, label: e.sourceHandle })))
  const [meta, setMeta] = useState({ name: wf.name, description: wf.description, enabled: wf.enabled, trigger: wf.trigger?.type ?? 'manual', filter: JSON.stringify(wf.trigger?.filter ?? {}) })
  const [selId, setSelId] = useState<string | null>(null)
  const [runOpen, setRunOpen] = useState(false)
  const [payload, setPayload] = useState('{}')
  const onConnect = useCallback((c: Connection) => setEdges((es) => addEdge({ ...c, id: `e${Date.now()}`, markerEnd: { type: MarkerType.ArrowClosed }, label: c.sourceHandle ?? undefined }, es)), [setEdges])
  const selNode = nodes.find((n) => n.id === selId)
  const setData = (patch: Record<string, unknown>) => setNodes((ns) => ns.map((n) => n.id === selId ? { ...n, data: { ...n.data, ...patch } } : n))
  const add = (type: string) => {
    const id = `${type}-${Math.random().toString(36).slice(2, 7)}`
    const data = type === 'action' ? { action: 'notify', params: { message: 'Workflow step', channel: 'soc' } } : type === 'condition' ? { field: 'trigger.severity', op: '>=', value: 'high' } : type === 'approval' ? { message: 'Approve containment step', impact: 'high' } : {}
    setNodes((ns) => [...ns, { id, type, position: { x: 160 + ns.length * 30, y: 240 + ns.length * 10 }, data }]); setSelId(id)
  }
  const graph = useMemo(() => ({ nodes: nodes.map(({ id, type, position, data }) => ({ id, type, position, data })), edges: edges.map(({ id, source, target, sourceHandle }) => ({ id, source, target, ...(sourceHandle ? { sourceHandle } : {}) })) }), [nodes, edges])
  const save = useAction(() => {
    let filter: unknown; try { filter = JSON.parse(meta.filter || '{}') } catch { throw new Error('Trigger filter must be JSON') }
    const body = { name: meta.name, description: meta.description, enabled: meta.enabled, trigger: { type: meta.trigger, filter }, graph }
    return wf.id ? api.put(`/automation/workflows/${wf.id}`, body) : api.post('/automation/workflows', body)
  })
  const run = useAction(() => { let p: unknown; try { p = JSON.parse(payload) } catch { throw new Error('Payload must be JSON') } return api.post(`/automation/workflows/${wf.id}/run`, p) })
  const actionDef = cat.data?.actions.find((a: any) => a.key === selNode?.data.action)
  return (
    <div className="space-y-3">
      <Panel bodyClass="p-3">
        <div className="grid md:grid-cols-[1fr_1fr_160px_1fr_auto] gap-2 items-end">
          <Field label="Name"><input className="input" value={meta.name} onChange={(e) => setMeta({ ...meta, name: e.target.value })} /></Field>
          <Field label="Description"><input className="input" value={meta.description} onChange={(e) => setMeta({ ...meta, description: e.target.value })} /></Field>
          <Field label="Trigger"><select className="input" value={meta.trigger} onChange={(e) => setMeta({ ...meta, trigger: e.target.value })}>{cat.data?.triggers.map((t: string) => <option key={t}>{t}</option>)}</select></Field>
          <Field label='Trigger filter (JSON, e.g. {"severity":"high"})'><input className="input mono" value={meta.filter} onChange={(e) => setMeta({ ...meta, filter: e.target.value })} /></Field>
          <label className="flex items-center gap-1.5 text-[12.5px] pb-2"><input type="checkbox" checked={meta.enabled} onChange={(e) => setMeta({ ...meta, enabled: e.target.checked })} />enabled</label>
        </div>
      </Panel>
      <div className="grid xl:grid-cols-[1fr_300px] gap-3">
        <div className="panel overflow-hidden">
          <div className="flex gap-1.5 p-2 border-b border-graphite-800 flex-wrap">
            {(['action', 'condition', 'approval', 'end'] as const).map((t) => <button key={t} className="btn-ghost" onClick={() => add(t)}><Plus size={12} />{t}</button>)}
            <div className="flex-1" />
            {selId && selNode?.type !== 'trigger' && <button className="btn-ghost" onClick={() => { setNodes((ns) => ns.filter((n) => n.id !== selId)); setEdges((es) => es.filter((e) => e.source !== selId && e.target !== selId)); setSelId(null) }}><Trash2 size={12} />Delete node</button>}
            {can('automation:write') && <Busy busy={save.busy} className="btn-primary" onClick={async () => { const r = await save.run(); if (r) onSaved(r) }}><Save size={13} />Save</Busy>}
            {wf.id && can('automation:execute') && <button className="btn-warn" onClick={() => setRunOpen(true)}><Play size={13} />Run</button>}
            {wf.id && can('automation:admin') && <button className="btn-ghost" onClick={async () => { await api.del(`/automation/workflows/${wf.id}`); onDeleted() }}>Delete</button>}
          </div>
          <div className="h-[540px]">
            <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} onNodesChange={onNodesChange} onEdgesChange={onEdgesChange} onConnect={onConnect} onNodeClick={(_, n) => setSelId(n.id)} onPaneClick={() => setSelId(null)} fitView deleteKeyCode={['Delete', 'Backspace']} proOptions={{ hideAttribution: true }}
              defaultEdgeOptions={{ style: { stroke: '#5b6676' } }}>
              <Background color="#1c222c" gap={20} /><Controls showInteractive={false} /><MiniMap pannable zoomable style={{ background: '#0a0d12' }} nodeColor="#262e3a" maskColor="rgba(5,7,10,.7)" />
            </ReactFlow>
          </div>
        </div>
        <Panel title="Node properties">
          {!selNode ? <Empty>Select a node. Connect nodes by dragging from a handle. Conditions have a true and a false output.</Empty> : (
            <div className="space-y-3">
              <div className="mono text-graphite-400">{selNode.id} · {selNode.type}</div>
              {selNode.type === 'action' && <>
                <Field label="Action"><select className="input" value={String(selNode.data.action ?? '')} onChange={(e) => setData({ action: e.target.value, params: {} })}>{cat.data?.actions.map((a: any) => <option key={a.key} value={a.key}>{a.label}</option>)}</select></Field>
                {actionDef && Object.entries(actionDef.params).map(([k, t]) => (
                  <Field key={k} label={`${k} (${t})`}><input className="input mono" value={(selNode.data.params as any)?.[k] !== undefined ? (typeof (selNode.data.params as any)[k] === 'string' ? (selNode.data.params as any)[k] : JSON.stringify((selNode.data.params as any)[k])) : ''}
                    onChange={(e) => { let v: unknown = e.target.value; if (t === 'int' && /^\d+$/.test(e.target.value)) v = Number(e.target.value); if (t === 'json') { try { v = JSON.parse(e.target.value) } catch { /* keep text */ } } setData({ params: { ...(selNode.data.params as object), [k]: v } }) }} placeholder="value or {{trigger.field}}" /></Field>
                ))}
                <label className="flex items-center gap-1.5 text-[12.5px]"><input type="checkbox" checked={!!selNode.data.continue_on_error} onChange={(e) => setData({ continue_on_error: e.target.checked })} />continue on error</label>
                <p className="text-[11px] text-graphite-400">Template values: {'{{trigger.id}}'}, {'{{trigger.severity}}'}, {'{{steps.<node>.<field>}}'}.</p>
              </>}
              {selNode.type === 'condition' && <>
                <Field label="Field"><input className="input mono" value={String(selNode.data.field ?? '')} onChange={(e) => setData({ field: e.target.value })} /></Field>
                <Field label="Operator"><select className="input" value={String(selNode.data.op ?? '==')} onChange={(e) => setData({ op: e.target.value })}>{cat.data?.operators.map((o: string) => <option key={o}>{o}</option>)}</select></Field>
                <Field label="Value"><input className="input mono" value={typeof selNode.data.value === 'string' ? selNode.data.value : JSON.stringify(selNode.data.value ?? '')} onChange={(e) => { let v: unknown = e.target.value; try { v = JSON.parse(e.target.value) } catch { /* string */ } setData({ value: v }) }} /></Field>
              </>}
              {selNode.type === 'approval' && <>
                <Field label="Message shown to the approver"><input className="input" value={String(selNode.data.message ?? '')} onChange={(e) => setData({ message: e.target.value })} /></Field>
                <Field label="Impact"><select className="input" value={String(selNode.data.impact ?? 'high')} onChange={(e) => setData({ impact: e.target.value })}>{['medium', 'high', 'critical'].map((o) => <option key={o}>{o}</option>)}</select></Field>
              </>}
              {selNode.type === 'trigger' && <Note>The trigger type and filter are set above the canvas.</Note>}
            </div>
          )}
        </Panel>
      </div>
      <ErrorBox error={save.error} />
      <Modal open={runOpen} onClose={() => setRunOpen(false)} title={`Run ${wf.name}`}>
        <Field label="Trigger payload (JSON)"><textarea className="input mono h-32" value={payload} onChange={(e) => setPayload(e.target.value)} /></Field>
        <p className="text-[11.5px] text-graphite-400 mt-1">Runs the saved version. Approval nodes pause the run until another user decides.</p>
        <div className="mt-2"><ErrorBox error={run.error} /></div>
        {run.result ? <Json value={run.result} className="mt-2" /> : null}
        <div className="flex justify-end mt-3"><Busy busy={run.busy} className="btn-warn" onClick={() => run.run()}><Play size={13} />Run</Busy></div>
      </Modal>
    </div>
  )
}

function Runs({ workflowId }: { workflowId?: number }) {
  const q = useApi<any[]>(`/automation/runs${qs({ workflow_id: workflowId })}`, { refreshOn: ['workflows'] })
  const [open, setOpen] = useState<any | null>(null)
  useEffect(() => setOpen(null), [workflowId])
  return (
    <div className="grid xl:grid-cols-2 gap-3">
      <Panel title={workflowId ? `Runs of workflow #${workflowId}` : 'All runs'} bodyClass="p-0 max-h-[640px] overflow-auto">
        <ErrorBox error={q.error} />
        {!q.data?.length ? <Empty>No runs.</Empty> : <table className="tbl"><tbody>{q.data.map((r) => (
          <tr key={r.id} className="cursor-pointer" onClick={() => setOpen(r)}><td className="mono">#{r.id}</td><td>wf #{r.workflow_id}</td><td><Status s={r.status} /></td><td className="text-[12px]">{r.started_by}</td><td className="text-[11.5px] text-graphite-400">{ago(r.created_at)}</td></tr>
        ))}</tbody></table>}
      </Panel>
      <Panel title="Execution log">{open ? (
        <div className="space-y-2">
          <div className="flex gap-2"><Status s={open.status} />{open.approval_id && <Badge tone="orange">approval #{open.approval_id}</Badge>}</div>
          {open.log.map((l: any, i: number) => <div key={i} className="border-l-2 border-graphite-700 pl-2 text-[12px]"><span className="text-graphite-400">{fmtDate(l.ts)}</span> <span className="mono text-cyan-400">{l.node}</span> {l.type} {l.action || ''} {l.msg || ''} {l.type === 'condition' && <span>→ {String(l.result)}</span>} {l.ok === true && <span className="text-ok">ok</span>} {l.error && <span className="text-crit">{l.error}</span>} {l.approval_id && <span className="text-flare-400">approval #{l.approval_id}</span>}</div>)}
          <div className="label">Trigger payload</div><Json value={open.trigger_payload} />
          {open.context && Object.keys(open.context).length > 0 && <><div className="label">Step outputs</div><Json value={open.context} /></>}
        </div>
      ) : <Empty>Select a run.</Empty>}</Panel>
    </div>
  )
}
