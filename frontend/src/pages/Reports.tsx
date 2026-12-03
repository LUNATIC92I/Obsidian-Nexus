import { Download, FilePlus2 } from 'lucide-react'
import { useState } from 'react'
import { Badge, Busy, Demo, Empty, ErrorBox, Field, KV, Note, PageHeader, Panel } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

const FORMATS = ['pdf', 'docx', 'html', 'csv', 'json'] as const

export default function Reports() {
  const { can } = useAuth()
  const types = useApi<Record<string, string>>('/reports/types')
  const list = useApi<any[]>('/reports')
  const eng = useApi<any[]>(can('engagements:read') ? '/engagements' : null)
  const inc = useApi<any[]>(can('incidents:read') ? '/incidents?limit=100' : null)
  const [type, setType] = useState('soc_daily')
  const [p, setP] = useState<Record<string, string>>({ days: '' })
  const [sel, setSel] = useState<number | null>(null)
  const gen = useAction(() => {
    const params: Record<string, unknown> = {}
    Object.entries(p).forEach(([k, v]) => { if (v) params[k] = /^\d+$/.test(v) ? Number(v) : v })
    return api.post('/reports', { report_type: type, params })
  })
  return (
    <div>
      <PageHeader title="Reports Center" subtitle="Eight report types built from platform data at generation time, exported to PDF, DOCX, HTML, CSV or JSON. Reports containing demonstration data say so on every export." />
      <div className="grid xl:grid-cols-[340px_1fr] gap-4">
        <div className="space-y-4">
          {can('reports:write') && (
            <Panel title="Generate">
              <div className="space-y-3">
                <Field label="Type"><select className="input" value={type} onChange={(e) => { setType(e.target.value); setP({ days: '' }) }}>{Object.entries(types.data ?? {}).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
                <Field label="Period in days (blank = default)"><input className="input" value={p.days ?? ''} onChange={(e) => setP({ ...p, days: e.target.value })} /></Field>
                {type === 'pentest' && <Field label="Engagement"><select className="input" value={p.engagement_id ?? ''} onChange={(e) => setP({ ...p, engagement_id: e.target.value })}><option value="">all</option>{eng.data?.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}</select></Field>}
                {type === 'incident_response' && <Field label="Incident"><select className="input" value={p.incident_id ?? ''} onChange={(e) => setP({ ...p, incident_id: e.target.value })}><option value="">all in period</option>{inc.data?.map((x) => <option key={x.id} value={x.id}>#{x.id} {x.title}</option>)}</select></Field>}
                {type === 'forensics' && <Field label="Host timeline"><input className="input" value={p.host ?? ''} onChange={(e) => setP({ ...p, host: e.target.value })} placeholder="ws-03" /></Field>}
                <ErrorBox error={gen.error} />
                <Busy busy={gen.busy} className="btn-primary w-full" onClick={async () => { const r: any = await gen.run(); if (r) { list.reload(); setSel(r.id) } }}><FilePlus2 size={14} />Generate</Busy>
              </div>
            </Panel>
          )}
          <Panel title="Generated reports" bodyClass="p-0 max-h-[560px] overflow-auto">
            <ErrorBox error={list.error} />
            {!list.data?.length ? <Empty>No reports.</Empty> : list.data.map((r) => (
              <button key={r.id} onClick={() => setSel(r.id)} className={`w-full text-left px-3 py-2.5 border-b border-graphite-800 hover:bg-graphite-800/50 ${sel === r.id ? 'bg-volt-500/10' : ''}`}>
                <div className="text-graphite-100 text-[12.5px]">{r.title} <Demo on={r.is_demo} /></div>
                <div className="text-[11px] text-graphite-400">{r.created_by} · {ago(r.created_at)} · {r.classification}</div>
              </button>
            ))}
          </Panel>
        </div>
        {sel ? <Preview id={sel} /> : <Panel><Empty>Select or generate a report.</Empty></Panel>}
      </div>
    </div>
  )
}

function Preview({ id }: { id: number }) {
  const q = useApi<any>(`/reports/${id}`)
  const [err, setErr] = useState<string | null>(null)
  const r = q.data
  if (!r) return <Panel><ErrorBox error={q.error} /></Panel>
  const c = r.content
  return (
    <Panel title={<span className="normal-case tracking-normal text-[13px] text-white">{r.title}</span>} actions={FORMATS.map((f) => (
      <button key={f} className="btn-ghost" onClick={async () => { setErr(null); try { await api.download(`/reports/${id}/export?fmt=${f}`, `onx-report-${id}.${f}`) } catch (e) { setErr((e as Error).message) } }}><Download size={12} />{f.toUpperCase()}</button>
    ))}>
      <ErrorBox error={err} />
      <div className="space-y-4">
        <div className="flex flex-wrap gap-2 items-center"><Badge tone="orange">{r.classification}</Badge><span className="text-[12px] text-graphite-400">generated {fmtDate(c.generated_at)} by {r.created_by} · period {c.period?.from ? `${fmtDate(c.period.from)} → ${fmtDate(c.period.to)}` : JSON.stringify(c.period)}</span></div>
        {c.contains_demo_data && <Note tone="orange">This report contains demonstration data. It does not describe real incidents.</Note>}
        {c.summary && <div><div className="label">Summary</div><KV items={Object.entries(c.summary).map(([k, v]) => [k.replace(/_/g, ' '), typeof v === 'object' ? JSON.stringify(v) : String(v ?? '')])} /></div>}
        {c.sections.map((s: any, i: number) => (
          <div key={i}>
            <div className="text-white font-medium mb-1.5">{s.title}</div>
            {s.type === 'kv' && <KV items={Object.entries(s.data || {}).map(([k, v]) => [k.replace(/_/g, ' '), typeof v === 'object' ? JSON.stringify(v) : String(v ?? '')])} />}
            {s.type === 'text' && <p className="text-graphite-200 whitespace-pre-wrap">{s.data}</p>}
            {s.type === 'list' && <ul className="list-disc ml-5 text-graphite-200">{(s.data || []).map((x: any, j: number) => <li key={j}>{typeof x === 'string' ? x : JSON.stringify(x)}</li>)}</ul>}
            {s.type === 'table' && (s.data?.length ? (
              <div className="overflow-auto max-h-80 border border-graphite-800 rounded-md"><table className="tbl"><thead><tr>{Object.keys(s.data[0]).map((k) => <th key={k}>{k}</th>)}</tr></thead><tbody>{s.data.slice(0, 200).map((row: any, j: number) => <tr key={j}>{Object.values(row).map((v: any, m) => <td key={m} className="text-[12px]">{typeof v === 'object' ? JSON.stringify(v) : String(v ?? '')}</td>)}</tr>)}</tbody></table></div>
            ) : <span className="text-graphite-400">No rows.</span>)}
          </div>
        ))}
        {c.recommendations?.length > 0 && <div><div className="text-white font-medium mb-1.5">Recommendations</div><ul className="list-disc ml-5 text-graphite-200">{c.recommendations.map((x: string, j: number) => <li key={j}>{x}</li>)}</ul></div>}
        {c.confidence_note && <p className="text-[11.5px] text-graphite-400">{c.confidence_note}</p>}
      </div>
    </Panel>
  )
}
