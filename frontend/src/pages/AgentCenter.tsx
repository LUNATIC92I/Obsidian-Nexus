import { Play, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ApprovalQueue } from '../components/Approvals'
import { KillSwitch } from '../components/KillSwitch'
import { Badge, Busy, Empty, ErrorBox, Field, Json, KV, Modal, Note, PageHeader, Panel, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

// Parameter templates per agent action (keys read by the backend agent actions).
const PRESETS: Record<string, Record<string, unknown>> = {
  ingest_report: { text: '', source: 'agent:threat_intel' }, correlate: { days: 7 }, enrich: { min_score: 40, limit: 10 }, generate_kql: { platform: 'defender', lookback: '7d' },
  triage: { min_severity: 'high', create_incidents: false }, hunt: { days: 7, analytics: [] }, prioritize: { enrich_cves: true, max_cves: 20 }, analyze: { days: 3 },
  scan: { engagement_id: null, targets: [], max_targets: 10 }, review: { days: 30 }, host_timeline: { entity_type: 'host', value: '', since: null }, verify_evidence: { evidence_ids: [] },
  triage_evidence: { evidence_id: null, import_iocs: false }, plan: { engagement_id: null }, recon: { engagement_id: null, targets: [] }, generate: { report_type: 'soc_daily', params: {} },
  propose_artex: { days: 7, save: true, use_llm: true, max_llm_rules: 3 },
}

export default function AgentCenter() {
  const [sp] = useSearchParams()
  const [tab, setTab] = useState<'agents' | 'runs' | 'approvals'>((sp.get('tab') as any) || 'agents')
  useEffect(() => { const t = sp.get('tab'); if (t) setTab(t as any) }, [sp])
  const settings = useApi<any>('/settings')
  const llm = settings.data?.llm
  return (
    <div>
      <PageHeader title="AI Agent Center" subtitle="Twelve specialised agents. Each runs with the intersection of its own permissions and the launching user's, every step is recorded, and high-impact actions wait for human approval." actions={<KillSwitch />} />
      {llm && <div className="mb-4"><Note>{llm.available
        ? <>Language model provider: <b>{llm.provider}</b> ({llm.model}). It writes commentary on agent results and may suggest draft detection rules, which are kept only when they pass their tests; it never decides authorisation or executes actions. Budget {llm.max_tokens_per_run} tokens per run.</>
        : <>No language model provider is configured (ONX_LLM_PROVIDER). Agents run their deterministic logic; LLM commentary is skipped. Configure an OpenAI-compatible, Anthropic or local Ollama endpoint to enable it.</>}</Note></div>}
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'agents', label: 'Agents' }, { key: 'runs', label: 'Runs and decision traces' }, { key: 'approvals', label: 'Approval queue' }]} />
      {tab === 'agents' && <Agents />}
      {tab === 'runs' && <Runs />}
      {tab === 'approvals' && <div className="grid xl:grid-cols-2 gap-4"><Panel title="Pending"><ApprovalQueue /></Panel><Panel title="Decided"><ApprovalQueue status="approved" /><div className="h-3" /><ApprovalQueue status="rejected" /></Panel></div>}
    </div>
  )
}

function Agents() {
  const { can } = useAuth()
  const q = useApi<any[]>('/agents')
  const [run, setRun] = useState<any | null>(null)
  return (
    <>
      <ErrorBox error={q.error} />
      <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-3">
        {q.data?.map((a) => (
          <div key={a.key} className="panel p-4 flex flex-col">
            <div className="flex items-start justify-between gap-2"><div><div className="text-white font-medium">{a.name}</div><div className="mono text-graphite-400">{a.key}</div></div>
              {can('agents:execute') && <button className="btn-ghost" onClick={() => setRun(a)}><Play size={13} />Run</button>}</div>
            <p className="text-graphite-300 text-[12.5px] mt-2 flex-1">{a.description}</p>
            <div className="mt-3 space-y-1.5 text-[11.5px]">
              <div><span className="text-graphite-400">Actions: </span>{a.actions.map((x: string) => <Badge key={x} tone="blue">{x}</Badge>)}</div>
              <div className="flex flex-wrap gap-1 items-center"><ShieldCheck size={12} className="text-graphite-400" />{a.permissions.map((p: string) => <span key={p} className="mono text-[10.5px] text-graphite-300">{p}</span>)}</div>
              {a.allowed_tools.length > 0 && <div><span className="text-graphite-400">Tools via gateway: </span>{a.allowed_tools.map((t: string) => <Badge key={t} tone="orange">{t}</Badge>)}</div>}
              <div className="text-graphite-400">limits: {a.max_steps} steps, {a.max_runtime_s}s</div>
            </div>
          </div>
        ))}
      </div>
      <RunAgent agent={run} onClose={() => setRun(null)} />
    </>
  )
}

function RunAgent({ agent, onClose }: { agent: any; onClose: () => void }) {
  const [action, setAction] = useState('')
  const [params, setParams] = useState('{}')
  const [bg, setBg] = useState(false)
  useEffect(() => { if (agent) { const a = agent.actions[0]; setAction(a); setParams(JSON.stringify(PRESETS[a] ?? {}, null, 2)) } }, [agent])
  const r = useAction(async () => {
    let p: unknown
    try { p = JSON.parse(params) } catch { throw new Error('Parameters must be valid JSON') }
    return api.post(`/agents/${agent.key}/run`, { action, params: p, background: bg })
  })
  const res = r.result as any
  const runQ = useApi<any>(res?.id ? `/agents/runs/${res.id}` : null, { refreshOn: ["agents"] })
  return (
    <Modal open={!!agent} onClose={() => { onClose(); r.setResult(null) }} title={agent ? `Run ${agent.name}` : ''} wide>
      {agent && (
        <div className="grid md:grid-cols-2 gap-4">
          <div className="space-y-3">
            <Field label="Action"><select className="input" value={action} onChange={(e) => { setAction(e.target.value); setParams(JSON.stringify(PRESETS[e.target.value] ?? {}, null, 2)) }}>{agent.actions.map((a: string) => <option key={a}>{a}</option>)}</select></Field>
            <Field label="Parameters (JSON)"><textarea className="input mono h-48" value={params} onChange={(e) => setParams(e.target.value)} /></Field>
            <label className="flex items-center gap-2 text-[12.5px]"><input type="checkbox" checked={bg} onChange={(e) => setBg(e.target.checked)} />Run in background (job queue)</label>
            <Note>The run uses only permissions held by both the agent and you. Tool executions still go through scope, ROE and approval checks.</Note>
            <ErrorBox error={r.error} />
            <Busy busy={r.busy} className="btn-primary" onClick={() => r.run()}><Play size={14} />Run</Busy>
          </div>
          <div>{res ? (runQ.data ? <RunTrace run={runQ.data} /> : <Json value={res} />) : <Empty>The decision trace appears here.</Empty>}</div>
        </div>
      )}
    </Modal>
  )
}

export function RunTrace({ run }: { run: any }) {
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2 flex-wrap"><Status s={run.status} /><span className="mono text-graphite-400">run #{run.id}</span><span className="text-graphite-400 text-[11.5px]">{run.duration_ms} ms · llm {run.llm_provider} · {run.tokens_used} tokens</span></div>
      {run.error && <ErrorBox error={run.error} />}
      <ol className="relative border-l border-graphite-700 ml-2">
        {run.steps?.map((s: any, i: number) => (
          <li key={i} className="ml-4 pb-2">
            <span className={`absolute -left-[5px] w-2.5 h-2.5 rounded-full mt-1 ${s.kind === 'error' || s.kind === 'denied' ? 'bg-crit' : s.kind === 'done' ? 'bg-ok' : s.kind === 'llm' ? 'bg-volt-400' : 'bg-cyan-400'}`} />
            <div className="text-[11px] text-graphite-400"><span className="uppercase tracking-wider text-cyan-400">{s.kind}</span> · {fmtDate(s.ts)}</div>
            <div className="text-[12.5px] text-graphite-100 whitespace-pre-wrap">{s.message}</div>
            {s.data && Object.keys(s.data).length > 0 && <details className="mt-1"><summary className="text-[11px] text-graphite-400 cursor-pointer">data</summary><Json value={s.data} /></details>}
          </li>
        ))}
      </ol>
      {run.output && Object.keys(run.output).length > 0 && <><div className="label">Output</div><Json value={run.output} /></>}
    </div>
  )
}

function Runs() {
  const agents = useApi<any[]>('/agents')
  const [agent, setAgent] = useState('')
  const q = useApi<any[]>(`/agents/runs${qs({ agent, limit: 100 })}`, { refreshOn: ['agents'] })
  const [open, setOpen] = useState<number | null>(null)
  const one = useApi<any>(open ? `/agents/runs/${open}` : null, { refreshOn: ['agents'] })
  return (
    <div className="grid xl:grid-cols-[1fr_520px] gap-4">
      <Panel title="Runs" actions={<select className="input w-48" value={agent} onChange={(e) => setAgent(e.target.value)}><option value="">all agents</option>{agents.data?.map((a) => <option key={a.key} value={a.key}>{a.name}</option>)}</select>} bodyClass="p-0 max-h-[680px] overflow-auto">
        <ErrorBox error={q.error} />
        {!q.data?.length ? <Empty>No runs.</Empty> : (
          <table className="tbl"><thead><tr><th>Run</th><th>Agent</th><th>Action</th><th>Mission</th><th>By</th><th>Status</th><th>Duration</th><th>When</th></tr></thead><tbody>{q.data.map((r) => (
            <tr key={r.id} className={`cursor-pointer ${open === r.id ? 'bg-volt-500/10' : ''}`} onClick={() => setOpen(r.id)}><td className="mono">#{r.id}</td><td>{r.agent}</td><td>{r.action}</td><td>{r.mission_id ? `#${r.mission_id}` : ''}</td><td className="text-[12px]">{r.launched_by}</td><td><Status s={r.status} /></td><td className="tabular-nums text-[12px]">{r.duration_ms} ms</td><td className="text-[11.5px] text-graphite-400">{ago(r.created_at)}</td></tr>
          ))}</tbody></table>
        )}
      </Panel>
      <Panel title="Decision trace">{one.data ? <><KV items={[['Params', <code key="p" className="mono text-[11px]">{JSON.stringify(one.data.params)}</code>]]} /><div className="h-3" /><RunTrace run={one.data} /></> : <Empty>Select a run.</Empty>}</Panel>
    </div>
  )
}
