import { CheckCircle2, FlaskConical, History, Plus, Save, XCircle } from 'lucide-react'
import { useEffect, useState } from 'react'
import { CoverageMatrix } from '../components/Coverage'
import { Badge, Busy, Empty, ErrorBox, Field, Json, Mitre, Note, PageHeader, Panel, Sev, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

const TEMPLATE = `title: New detection
id: onx-custom-0001
status: test
description: Describe what the rule detects and why.
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\\\rundll32.exe'
    CommandLine|contains: 'javascript:'
  condition: selection
level: high
tags: [attack.defense_evasion, attack.t1218.011]
`

export default function Detection() {
  const [tab, setTab] = useState<'rules' | 'coverage'>('rules')
  return (
    <div>
      <PageHeader title="Detection Engineering" subtitle="Sigma rule lifecycle: write, validate, convert to KQL, test against the labelled lab dataset (precision and recall), retro-hunt stored telemetry, then promote to production with separate approval." />
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'rules', label: 'Rules' }, { key: 'coverage', label: 'ATT&CK coverage' }]} />
      {tab === 'rules' ? <Rules /> : <Panel><CoverageMatrix /></Panel>}
    </div>
  )
}

function Rules() {
  const list = useApi<any[]>('/detection/rules', { refreshOn: ['alerts'] })
  const [sel, setSel] = useState<any | null>(null)
  const [status, setStatus] = useState('')
  const rows = (list.data || []).filter((r) => !status || r.status === status)
  const first = rows[0]
  useEffect(() => { if (!sel && first) setSel(first) }, [sel, first])
  return (
    <div className="grid xl:grid-cols-[380px_1fr] gap-4">
      <Panel title="Rules" actions={<button className="btn-ghost" onClick={() => setSel({ content: TEMPLATE, status: 'draft', description: '' })}><Plus size={13} />New</button>} bodyClass="p-0">
        <div className="flex gap-1 p-2 border-b border-graphite-800 flex-wrap">{['', 'draft', 'test', 'production', 'disabled'].map((s) => <button key={s} className={`text-[11.5px] px-2 py-0.5 rounded ${s === status ? 'bg-volt-500 text-white' : 'text-graphite-300 hover:text-white'}`} onClick={() => setStatus(s)}>{s || 'all'}</button>)}</div>
        <ErrorBox error={list.error} />
        <div className="max-h-[700px] overflow-auto">{rows.map((r) => (
          <button key={r.id} onClick={() => setSel(r)} className={`w-full text-left px-3 py-2.5 border-b border-graphite-800 hover:bg-graphite-800/50 ${sel?.id === r.id ? 'bg-volt-500/10' : ''}`}>
            <div className="flex justify-between gap-2"><span className="text-graphite-100">{r.title}</span><Status s={r.status} /></div>
            <div className="flex items-center gap-2 mt-1"><Sev s={r.severity} /><span className="text-[11px] text-graphite-400">v{r.version} · {r.hit_count} {r.hit_count === 1 ? 'hit' : 'hits'} · {r.last_test?.passed === true ? 'test passed' : r.last_test?.passed === false ? 'test failed' : 'untested'}</span><ProposalBadges tags={r.tags} /></div>
          </button>
        ))}</div>
      </Panel>
      {sel ? <Editor key={sel.id ?? 'new'} rule={sel} onSaved={(r) => { list.reload(); setSel(r) }} onDeleted={() => { list.reload(); setSel(null) }} /> : <Panel><Empty>Select a rule or create one.</Empty></Panel>}
    </div>
  )
}

// Rules written by the detection engineering agent stay drafts until a person tests and promotes them.
function ProposalBadges({ tags }: { tags?: string[] }) {
  if (!tags?.includes('proposed-by-agent')) return null
  return <>{tags.includes('model-generated') ? <Badge tone="orange">model-generated proposal</Badge> : <Badge tone="blue">agent proposal</Badge>}</>
}

function Editor({ rule, onSaved, onDeleted }: { rule: any; onSaved: (r: any) => void; onDeleted: () => void }) {
  const { can } = useAuth()
  const [content, setContent] = useState(rule.content)
  const [status, setStatus] = useState(rule.status)
  const [description, setDescription] = useState(rule.description || '')
  const [tab, setTab] = useState<'validate' | 'lab' | 'custom' | 'retro'>('validate')
  const dirty = content !== rule.content
  const val = useAction(() => api.post('/detection/validate', { content }))
  const save = useAction(() => rule.id ? api.put(`/detection/rules/${rule.id}`, { content, status, description }) : api.post('/detection/rules', { content, status, description }))
  const lab = useAction(() => api.post(`/detection/rules/${rule.id}/test`, {}))
  const [evs, setEvs] = useState('[\n  {"id": "e1", "category": "process", "process_name": "rundll32.exe", "command_line": "rundll32.exe javascript:\\"\\\\..\\\\mshtml,RunHTMLApplication\\""},\n  {"id": "e2", "category": "process", "process_name": "rundll32.exe", "command_line": "rundll32.exe shell32.dll,Control_RunDLL"}\n]')
  const [exp, setExp] = useState('e1')
  const custom = useAction(() => { let e: unknown; try { e = JSON.parse(evs) } catch { throw new Error('Events must be a JSON array') } return api.post('/detection/test', { content, events: e, expected_match_ids: exp.split(/[\s,]+/).filter(Boolean) }) })
  const [days, setDays] = useState(7)
  const [mkAlerts, setMkAlerts] = useState(false)
  const retro = useAction(() => api.post(`/detection/rules/${rule.id}/retro${qs({ days, create_alerts: mkAlerts })}`))
  useEffect(() => { val.run() }, []) // eslint-disable-line
  const v = val.result as any
  const lt = (lab.result as any) || (!dirty ? rule.last_test : null)
  return (
    <div className="space-y-4">
      <Panel title={rule.id ? `Rule #${rule.id} · v${rule.version}` : 'New rule'} actions={<>
        <select className="input w-36" value={status} onChange={(e) => setStatus(e.target.value)}>{['draft', 'test', 'production', 'disabled'].map((s) => <option key={s}>{s}</option>)}</select>
        {can('detection:write') && <Busy busy={save.busy} className="btn-primary" onClick={async () => { const r = await save.run(); if (r) onSaved(r) }}><Save size={14} />Save</Busy>}
        {rule.id && can('detection:admin') && <button className="btn-ghost" onClick={async () => { await api.del(`/detection/rules/${rule.id}`); onDeleted() }}>Delete</button>}
      </>}>
        <textarea className="input mono h-80 leading-relaxed" spellCheck={false} value={content} onChange={(e) => setContent(e.target.value)} />
        <input className="input mt-2" placeholder="Description / rationale" value={description} onChange={(e) => setDescription(e.target.value)} />
        <div className="mt-2 flex flex-wrap gap-2 items-center">
          {rule.mitre_techniques && <Mitre ids={rule.mitre_techniques} />}
          <ProposalBadges tags={rule.tags} />
          {status === 'production' && rule.status !== 'production' && <Badge tone="orange">promotion needs detection:approve and a passing lab test on the saved content</Badge>}
          {dirty && rule.id && <Badge tone="orange">unsaved changes: saving resets the last test</Badge>}
          {rule.author && <span className="text-[11px] text-graphite-400">author {rule.author} · updated {ago(rule.updated_at)}</span>}
        </div>
        <div className="mt-2"><ErrorBox error={save.error} /></div>
      </Panel>
      <Panel>
        <Tabs value={tab} onChange={setTab} tabs={[{ key: 'validate', label: 'Validate / KQL' }, { key: 'lab', label: 'Lab test' }, { key: 'custom', label: 'Custom test' }, { key: 'retro', label: 'Retro-hunt' }]} />
        {tab === 'validate' && <div className="space-y-2"><Busy busy={val.busy} className="btn-ghost" onClick={() => val.run()}>Validate</Busy><ErrorBox error={val.error} />
          {v && (v.valid ? <><div className="flex items-center gap-2 text-ok"><CheckCircle2 size={15} />Valid Sigma: {v.title} ({v.level})</div><div className="label mt-2">Microsoft Defender / Sentinel KQL</div><Json value={v.kql} /></> : <div className="flex items-center gap-2 text-crit"><XCircle size={15} />{v.error}</div>)}</div>}
        {tab === 'lab' && (rule.id ? <div className="space-y-2">
          <Note>The lab dataset holds labelled benign and malicious events (never stored as telemetry). The test passes when every expected event matches and no benign event does. ARTEX proposals (onx-artex-*) are also tested on their own labelled samples.</Note>
          <Busy busy={lab.busy} disabled={dirty} className="btn-primary" onClick={async () => { await lab.run() }}><FlaskConical size={14} />Run lab test on saved version</Busy>
          {dirty && <span className="text-[11.5px] text-flare-400 ml-2">save first</span>}
          <ErrorBox error={lab.error} />{lt && Object.keys(lt).length > 0 && <TestResult r={lt} />}
        </div> : <Empty>Save the rule first.</Empty>)}
        {tab === 'custom' && <div className="grid md:grid-cols-2 gap-3">
          <Field label="Events (JSON array, ONX normalised fields)"><textarea className="input mono h-48" value={evs} onChange={(e) => setEvs(e.target.value)} /></Field>
          <div className="space-y-2"><Field label="Expected matching event ids"><input className="input mono" value={exp} onChange={(e) => setExp(e.target.value)} /></Field>
            <Busy busy={custom.busy} className="btn-primary" onClick={() => custom.run()}><FlaskConical size={14} />Test current editor content</Busy><ErrorBox error={custom.error} />{custom.result ? <TestResult r={custom.result} /> : null}</div>
        </div>}
        {tab === 'retro' && (rule.id ? <div className="space-y-2">
          <div className="flex gap-3 items-end"><Field label="Days"><input className="input w-24" type="number" value={days} onChange={(e) => setDays(Number(e.target.value))} /></Field>
            {can('detection:execute') && <label className="flex items-center gap-1.5 text-[12.5px] pb-2"><input type="checkbox" checked={mkAlerts} onChange={(e) => setMkAlerts(e.target.checked)} />create alerts for matches</label>}
            <Busy busy={retro.busy} className="btn-primary" onClick={() => retro.run()}><History size={14} />Run over stored events</Busy></div>
          <ErrorBox error={retro.error} />{retro.result ? <Json value={retro.result} /> : null}
        </div> : <Empty>Save the rule first.</Empty>)}
      </Panel>
    </div>
  )
}

function TestResult({ r }: { r: any }) {
  return (
    <div className={`rounded-md border p-3 ${r.passed ? 'border-ok/50 bg-ok/5' : 'border-flare-500/50 bg-flare-500/5'}`}>
      <div className="flex items-center gap-2 font-medium">{r.passed ? <><CheckCircle2 size={15} className="text-ok" />Passed</> : <><XCircle size={15} className="text-flare-400" />Not passed</>}</div>
      <div className="grid grid-cols-3 md:grid-cols-6 gap-3 mt-2 text-[12px]">
        {[['events', r.events_tested], ['true pos.', r.true_positives], ['false pos.', r.false_positives], ['false neg.', r.false_negatives], ['precision', r.precision], ['recall', r.recall]].map(([k, v]) => <div key={k as string}><div className="text-graphite-400">{k}</div><div className="text-white tabular-nums">{v ?? 'n/a'}</div></div>)}
      </div>
      {r.matched_event_ids && <div className="mono text-[11px] text-graphite-300 mt-2">matched: {r.matched_event_ids.join(', ') || 'none'}</div>}
    </div>
  )
}
