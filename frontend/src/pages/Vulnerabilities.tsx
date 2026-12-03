import { Calculator, Plus, Search, Sparkles, Upload } from 'lucide-react'
import { useState } from 'react'
import { Bars, SevDonut } from '../components/charts'
import { Badge, Busy, Demo, Empty, ErrorBox, Field, Json, KV, Modal, Note, PageHeader, Panel, ScoreBar, Sev, Stat, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

export default function Vulnerabilities() {
  const [tab, setTab] = useState<'dash' | 'list' | 'import' | 'cvss'>('dash')
  return (
    <div>
      <PageHeader title="Vulnerability Management" subtitle="Findings from scanners and pentests, contextual risk (CVSS, exposure, asset criticality, KEV and EPSS when enriched), verification status and remediation SLAs." />
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'dash', label: 'Remediation dashboard' }, { key: 'list', label: 'Findings' }, { key: 'import', label: 'Import / add' }, { key: 'cvss', label: 'CVSS 3.1 calculator' }]} />
      {tab === 'dash' && <Dash />}
      {tab === 'list' && <List />}
      {tab === 'import' && <ImportAdd />}
      {tab === 'cvss' && <Cvss />}
    </div>
  )
}

function Dash() {
  const q = useApi<any>('/vulns/dashboard', { refreshOn: ['vulns'] })
  const d = q.data
  if (!d) return <ErrorBox error={q.error} />
  const open = Object.values(d.open_by_severity as Record<string, number>).reduce((a, b) => a + b, 0)
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <Stat label="Open" value={open} tone="orange" /><Stat label="Overdue (SLA)" value={d.overdue} tone="red" /><Stat label="Internet-exposed open" value={d.exposed_open} tone="orange" />
        <Stat label="Remediated" value={d.by_status.remediated ?? 0} tone="green" /><Stat label="Mean days to remediate" value={d.mean_days_to_remediate ?? 'n/a'} tone="cyan" />
      </div>
      <div className="grid xl:grid-cols-3 gap-4">
        <Panel title="Open by severity"><SevDonut counts={d.open_by_severity} /></Panel>
        <Panel title="By status"><Bars data={Object.entries(d.by_status).map(([s, n]) => ({ s, n }))} x="s" y="n" color="#22d3ee" /></Panel>
        <Panel title="Highest contextual risk" bodyClass="p-0">
          <table className="tbl"><tbody>{d.top_risks.map((v: any) => <tr key={v.id}><td><div>{v.title}</div><div className="mono text-[11px] text-graphite-400">{v.host}{v.cve_id ? ` · ${v.cve_id}` : ''} · due {fmtDate(v.due_date)}</div></td><td className="w-28"><ScoreBar v={v.risk_score} /></td></tr>)}</tbody></table>
        </Panel>
      </div>
    </div>
  )
}

function List() {
  const [f, setF] = useState({ status: 'open', severity: '', host: '' })
  const [ap, setAp] = useState(f)
  const q = useApi<any[]>(`/vulns${qs({ ...ap, limit: 500 })}`, { refreshOn: ['vulns'] })
  const [open, setOpen] = useState<number | null>(null)
  return (
    <>
      <div className="flex flex-wrap gap-2 mb-3">
        <select className="input w-40" value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}><option value="">any status</option>{['open', 'in_remediation', 'remediated', 'accepted', 'false_positive'].map((s) => <option key={s}>{s}</option>)}</select>
        <select className="input w-36" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}><option value="">any severity</option>{['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s}>{s}</option>)}</select>
        <input className="input w-48" placeholder="host" value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })} />
        <button className="btn-ghost" onClick={() => setAp(f)}><Search size={14} />Filter</button>
      </div>
      <ErrorBox error={q.error} />
      <Panel bodyClass="p-0 max-h-[680px] overflow-auto">
        {!q.data?.length ? <Empty>No findings.</Empty> : (
          <table className="tbl"><thead><tr><th>Finding</th><th>Host</th><th>CVE</th><th>CVSS</th><th>Risk</th><th>Severity</th><th>Verification</th><th>Status</th><th>Due</th></tr></thead><tbody>{q.data.map((v) => (
            <tr key={v.id} className="cursor-pointer" onClick={() => setOpen(v.id)}><td>{v.title} <Demo on={v.is_demo} /><div className="text-[11px] text-graphite-400">{v.scanner}</div></td><td className="mono text-[11.5px]">{v.host}{v.port ? `:${v.port}` : ''}</td><td className="mono text-[11.5px]">{v.cve_id}</td><td className="tabular-nums">{v.cvss_score ?? ''}</td><td className="w-28"><ScoreBar v={v.risk_score} /></td><td><Sev s={v.severity} /></td><td><Status s={v.verification} /></td><td><Status s={v.status} /></td><td className="text-[11.5px]">{fmtDate(v.due_date)}</td></tr>
          ))}</tbody></table>
        )}
      </Panel>
      <VulnDetail id={open} onClose={() => setOpen(null)} onChanged={q.reload} />
    </>
  )
}

function VulnDetail({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const q = useApi<any>(id ? `/vulns/${id}` : null)
  const [note, setNote] = useState('')
  const [ev, setEv] = useState('')
  const patch = useAction((body: any) => api.patch(`/vulns/${id}`, { note, ...body }))
  const enrich = useAction((cve: string) => api.post(`/vulns/cve/${cve}/enrich`))
  const v = q.data
  const done = async (p: Promise<unknown>) => { if (await p) { q.reload(); onChanged(); setNote('') } }
  return (
    <Modal open={!!id} onClose={onClose} title={v ? <span>{v.title} <Demo on={v.is_demo} /></span> : 'Finding'} wide>
      <ErrorBox error={q.error || patch.error || enrich.error} />
      {v && (
        <div className="grid md:grid-cols-2 gap-4">
          <div className="space-y-3">
            <KV items={[['Host', `${v.host}${v.port ? ':' + v.port : ''} ${v.service || ''}`], ['CVE', v.cve_id], ['CVSS', `${v.cvss_score ?? 'n/a'} ${v.cvss_vector || ''}`], ['Severity', <Sev key="s" s={v.severity} />], ['Contextual risk', <ScoreBar key="r" v={v.risk_score} />],
              ['Status', <Status key="st" s={v.status} />], ['Verification', <Status key="ve" s={v.verification} />], ['OWASP', v.owasp?.join(', ')], ['Scanner', v.scanner], ['Due', fmtDate(v.due_date)], ['Remediated', fmtDate(v.remediated_at)]]} />
            <div><div className="label">Risk factors</div><Json value={v.risk_factors} /></div>
            {v.cve && <div><div className="label">CVE intelligence</div><Json value={v.cve} /></div>}
            {v.cve_id && can('vulns:write') && <Busy busy={enrich.busy} className="btn-ghost" onClick={async () => { await enrich.run(v.cve_id); q.reload() }}><Sparkles size={14} />Enrich {v.cve_id} (NVD, CISA KEV, EPSS)</Busy>}
          </div>
          <div className="space-y-3">
            <div><div className="label">Description</div><p className="text-graphite-200 whitespace-pre-wrap">{v.description || 'n/a'}</p></div>
            <div><div className="label">Remediation</div><p className="text-graphite-200 whitespace-pre-wrap">{v.remediation || 'n/a'}</p></div>
            <div><div className="label">Evidence</div>{v.evidence?.length ? <Json value={v.evidence} /> : <span className="text-graphite-400">none</span>}</div>
            {can('vulns:write') && (
              <div className="border-t border-graphite-800 pt-3 space-y-2">
                <input className="input" placeholder="Note (recorded in history)" value={note} onChange={(e) => setNote(e.target.value)} />
                <div className="flex flex-wrap gap-1">{['open', 'in_remediation', 'remediated', 'accepted', 'false_positive'].filter((s) => s !== v.status).map((s) => <button key={s} className="btn-ghost" onClick={() => done(patch.run({ status: s }))}>{s.replace('_', ' ')}</button>)}</div>
                <div className="label">Verification</div>
                <textarea className="input mono" rows={2} placeholder="Evidence for confirmation (request/response, screenshot reference, command output)" value={ev} onChange={(e) => setEv(e.target.value)} />
                <div className="flex flex-wrap gap-1">
                  <button className="btn-warn" onClick={() => done(patch.run({ verification: 'confirmed', evidence: ev ? [{ type: 'analyst', note: ev }] : undefined }))}>Mark confirmed</button>
                  <button className="btn-ghost" onClick={() => done(patch.run({ verification: 'false_positive', evidence: ev ? [{ type: 'analyst', note: ev }] : undefined }))}>Not reproducible</button>
                  <button className="btn-ghost" onClick={() => done(patch.run({ verification: 'to_verify' }))}>Back to verify</button>
                </div>
                <p className="text-[11px] text-graphite-400">Confirming a finding requires evidence, either already attached or provided here.</p>
              </div>
            )}
            {v.history?.length > 0 && <div><div className="label">History</div>{v.history.slice().reverse().map((h: any, i: number) => <div key={i} className="text-[11.5px] text-graphite-300">{fmtDate(h.ts)} {h.by}: {h.event} {h.note || ''} {h.changes ? JSON.stringify(h.changes) : ''}</div>)}</div>}
          </div>
        </div>
      )}
    </Modal>
  )
}

function ImportAdd() {
  const { can } = useAuth()
  const [scanner, setScanner] = useState('nuclei')
  const [file, setFile] = useState<File | null>(null)
  const imp = useAction(async () => { const fd = new FormData(); fd.append('file', file!); return api.upload(`/vulns/import${qs({ scanner })}`, fd) })
  const [f, setF] = useState<any>({ title: '', host: '', port: '', service: '', cve_id: '', cvss_vector: '', severity: '', description: '', remediation: '', verification: 'to_verify' })
  const add = useAction(() => api.post('/vulns', { ...f, port: f.port ? Number(f.port) : null, severity: f.severity || null, cve_id: f.cve_id || null, cvss_vector: f.cvss_vector || null }))
  if (!can('vulns:write')) return <Empty>Requires vulns:write.</Empty>
  const set = (k: string) => (e: any) => setF({ ...f, [k]: e.target.value })
  return (
    <div className="grid xl:grid-cols-2 gap-4">
      <Panel title="Import scanner results">
        <div className="space-y-3">
          <Field label="Scanner"><select className="input" value={scanner} onChange={(e) => setScanner(e.target.value)}><option value="nuclei">Nuclei (JSON lines)</option><option value="zap">OWASP ZAP (JSON report)</option></select></Field>
          <input type="file" className="text-[12.5px]" onChange={(e) => setFile(e.target.files?.[0] || null)} />
          <Busy busy={imp.busy} disabled={!file} className="btn-primary" onClick={() => imp.run()}><Upload size={14} />Import</Busy>
          <p className="text-[11.5px] text-graphite-400">Imported findings start as "to verify". Duplicates are merged by fingerprint (host, port, template or CVE).</p>
          <ErrorBox error={imp.error} />{imp.result && <Json value={imp.result} />}
        </div>
      </Panel>
      <Panel title="Add a finding manually">
        <div className="grid grid-cols-2 gap-2">
          <Field label="Title" className="col-span-2"><input className="input" value={f.title} onChange={set('title')} /></Field>
          <Field label="Host"><input className="input" value={f.host} onChange={set('host')} /></Field>
          <div className="grid grid-cols-2 gap-2"><Field label="Port"><input className="input" value={f.port} onChange={set('port')} /></Field><Field label="Service"><input className="input" value={f.service} onChange={set('service')} /></Field></div>
          <Field label="CVE"><input className="input mono" value={f.cve_id} onChange={set('cve_id')} placeholder="CVE-2024-..." /></Field>
          <Field label="Severity (blank = from CVSS)"><select className="input" value={f.severity} onChange={set('severity')}><option value="" />{['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s}>{s}</option>)}</select></Field>
          <Field label="CVSS 3.1 vector" className="col-span-2"><input className="input mono" value={f.cvss_vector} onChange={set('cvss_vector')} /></Field>
          <Field label="Description" className="col-span-2"><textarea className="input" rows={2} value={f.description} onChange={set('description')} /></Field>
          <Field label="Remediation" className="col-span-2"><textarea className="input" rows={2} value={f.remediation} onChange={set('remediation')} /></Field>
        </div>
        <div className="mt-3"><ErrorBox error={add.error} /></div>
        {add.result && <div className="mt-2"><Note>Created finding #{(add.result as any).id}</Note></div>}
        <Busy busy={add.busy} className="btn-primary mt-3" onClick={() => add.run()}><Plus size={14} />Add</Busy>
      </Panel>
    </div>
  )
}

const METRICS: [string, string, [string, string][]][] = [
  ['AV', 'Attack vector', [['N', 'Network'], ['A', 'Adjacent'], ['L', 'Local'], ['P', 'Physical']]], ['AC', 'Attack complexity', [['L', 'Low'], ['H', 'High']]],
  ['PR', 'Privileges required', [['N', 'None'], ['L', 'Low'], ['H', 'High']]], ['UI', 'User interaction', [['N', 'None'], ['R', 'Required']]], ['S', 'Scope', [['U', 'Unchanged'], ['C', 'Changed']]],
  ['C', 'Confidentiality', [['H', 'High'], ['L', 'Low'], ['N', 'None']]], ['I', 'Integrity', [['H', 'High'], ['L', 'Low'], ['N', 'None']]], ['A', 'Availability', [['H', 'High'], ['L', 'Low'], ['N', 'None']]],
]
function Cvss() {
  const [m, setM] = useState<Record<string, string>>({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' })
  const vector = 'CVSS:3.1/' + METRICS.map(([k]) => `${k}:${m[k]}`).join('/')
  const a = useAction(() => api.post('/vulns/cvss', { vector }))
  const r = a.result as any
  return (
    <div className="grid md:grid-cols-[1fr_320px] gap-4 max-w-5xl">
      <Panel title="Base metrics">
        <div className="space-y-3">{METRICS.map(([k, label, opts]) => (
          <div key={k} className="flex items-center gap-3"><span className="w-40 text-graphite-300 text-[12.5px]">{label}</span><div className="flex gap-1">{opts.map(([v, l]) => <button key={v} className={m[k] === v ? 'btn-primary' : 'btn-ghost'} onClick={() => setM({ ...m, [k]: v })}>{l}</button>)}</div></div>
        ))}</div>
      </Panel>
      <Panel title="Score">
        <div className="mono text-[11.5px] break-all text-graphite-200 mb-3">{vector}</div>
        <Busy busy={a.busy} className="btn-primary w-full" onClick={() => a.run()}><Calculator size={14} />Compute</Busy>
        <ErrorBox error={a.error} />
        {r && <div className="mt-4 text-center"><div className="text-4xl font-semibold text-white">{r.base_score}</div><div className="mt-1"><Sev s={r.severity} /></div></div>}
        <div className="mt-3 text-[11px] text-graphite-400">Computed by the backend implementation of the FIRST CVSS v3.1 specification.</div>
        <Badge tone="grey">v3.1</Badge>
      </Panel>
    </div>
  )
}
