import { Download, RefreshCw, Search, Sparkles, Upload } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Bars, TrendArea } from '../components/charts'
import { Badge, Busy, Demo, Empty, ErrorBox, Field, Json, KV, Mitre, Modal, Note, PageHeader, Panel, ScoreBar, Sev, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate, splitList } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

type Tab = 'iocs' | 'analyze' | 'extract' | 'import' | 'kql' | 'feeds' | 'infra' | 'trends'

export default function ThreatIntel() {
  const [sp] = useSearchParams()
  const [tab, setTab] = useState<Tab>(sp.get('analyze') ? 'analyze' : 'iocs')
  useEffect(() => { if (sp.get('analyze')) setTab('analyze') }, [sp])
  return (
    <div>
      <PageHeader title="Threat Intelligence" subtitle="Indicator lifecycle: collection, normalisation, enrichment, scoring, correlation with telemetry, expiry and export (STIX 2.1, MISP, CSV, KQL)." />
      <Tabs value={tab} onChange={setTab} tabs={[
        { key: 'iocs', label: 'Indicators' }, { key: 'analyze', label: 'Analyse' }, { key: 'extract', label: 'Extract from report' }, { key: 'import', label: 'Import / export' },
        { key: 'kql', label: 'KQL generator' }, { key: 'feeds', label: 'Feeds' }, { key: 'infra', label: 'Suspicious infrastructure' }, { key: 'trends', label: 'Trends' },
      ]} />
      {tab === 'iocs' && <Indicators />}
      {tab === 'analyze' && <Analyze initial={sp.get('analyze') || ''} />}
      {tab === 'extract' && <Extract />}
      {tab === 'import' && <ImportExport />}
      {tab === 'kql' && <Kql />}
      {tab === 'feeds' && <Feeds />}
      {tab === 'infra' && <Infra />}
      {tab === 'trends' && <Trends />}
    </div>
  )
}

function Indicators() {
  const { can } = useAuth()
  const [f, setF] = useState({ q: '', type: '', status: 'active', min_score: '' })
  const [applied, setApplied] = useState(f)
  const list = useApi<any[]>(`/intel/indicators${qs({ ...applied, limit: 200 })}`, { refreshOn: ['intel'] })
  const [sel, setSel] = useState<any | null>(null)
  const [add, setAdd] = useState(false)
  const corr = useAction(() => api.post('/intel/correlate?days=7'))
  const exp = useAction(() => api.post('/intel/expire'))
  return (
    <>
      <div className="flex flex-wrap gap-2 mb-3 items-end">
        <input className="input w-64" placeholder="Search value, actor, family" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} onKeyDown={(e) => e.key === 'Enter' && setApplied(f)} />
        <select className="input w-32" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}>
          <option value="">all types</option>{['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email', 'cve'].map((t) => <option key={t}>{t}</option>)}
        </select>
        <select className="input w-32" value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}>
          <option value="">any status</option>{['active', 'expired', 'false_positive', 'revoked'].map((t) => <option key={t}>{t}</option>)}
        </select>
        <input className="input w-28" placeholder="min score" value={f.min_score} onChange={(e) => setF({ ...f, min_score: e.target.value })} />
        <button className="btn-ghost" onClick={() => setApplied(f)}><Search size={14} />Filter</button>
        <div className="flex-1" />
        {can('intel:execute') && <Busy busy={corr.busy} className="btn-ghost" onClick={async () => { await corr.run(); list.reload() }}><RefreshCw size={14} />Correlate 7d</Busy>}
        {can('intel:write') && <Busy busy={exp.busy} className="btn-ghost" onClick={async () => { await exp.run(); list.reload() }}>Expire stale</Busy>}
        {can('intel:write') && <button className="btn-primary" onClick={() => setAdd(true)}>Add indicator</button>}
      </div>
      {corr.result && <div className="mb-2"><Note>Correlation: {JSON.stringify(corr.result)}</Note></div>}
      {exp.result && <div className="mb-2"><Note>Expiry: {JSON.stringify(exp.result)}</Note></div>}
      <ErrorBox error={list.error || corr.error || exp.error} />
      <Panel bodyClass="p-0 max-h-[640px] overflow-auto">
        {!list.data?.length ? <Empty>No indicators match.</Empty> : (
          <table className="tbl">
            <thead><tr><th>Type</th><th>Value</th><th>Risk</th><th>Severity</th><th>Conf.</th><th>Sightings</th><th>Actor / family</th><th>Sources</th><th>Status</th><th>Expires</th></tr></thead>
            <tbody>{list.data.map((i) => (
              <tr key={i.id} className="cursor-pointer" onClick={() => setSel(i)}>
                <td><Badge tone="blue">{i.ioc_type}</Badge></td>
                <td className="mono max-w-[340px] truncate" title={i.value}>{i.value} <Demo on={i.is_demo} /></td>
                <td className="w-28"><ScoreBar v={i.risk_score} /></td><td><Sev s={i.severity} /></td><td className="tabular-nums">{i.confidence}</td>
                <td className="tabular-nums">{i.sighting_count}</td><td className="text-[12px]">{i.threat_actor}{i.malware_family ? ` / ${i.malware_family}` : ''}</td>
                <td className="text-[11.5px] text-graphite-300">{i.sources.join(', ')}</td><td><Status s={i.status} /></td><td className="text-[11.5px] text-graphite-400">{fmtDate(i.valid_until)}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Panel>
      <IndicatorDetail ioc={sel} onClose={() => setSel(null)} onChanged={() => list.reload()} />
      <AddIndicator open={add} onClose={() => setAdd(false)} onDone={() => { setAdd(false); list.reload() }} />
    </>
  )
}

function IndicatorDetail({ ioc, onClose, onChanged }: { ioc: any; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const full = useApi<any>(ioc ? `/intel/indicators/${ioc.id}` : null)
  const enrich = useAction(() => api.post(`/intel/indicators/${ioc.id}/enrich`))
  const patch = useAction((status: string) => api.patch(`/intel/indicators/${ioc.id}`, { status }))
  const i = full.data || ioc
  return (
    <Modal open={!!ioc} onClose={onClose} title={<span className="mono">{ioc?.value}</span>} wide>
      {i && (
        <div className="grid md:grid-cols-2 gap-4">
          <div className="space-y-3">
            <KV items={[['Type', i.ioc_type], ['Risk', <ScoreBar key="r" v={i.risk_score} />], ['Severity', <Sev key="s" s={i.severity} />], ['Confidence', i.confidence], ['TLP', i.tlp],
              ['Status', <Status key="st" s={i.status} />], ['Actor', i.threat_actor], ['Family', i.malware_family], ['Campaign', i.campaign], ['First seen', fmtDate(i.first_seen)], ['Last seen', fmtDate(i.last_seen)],
              ['Valid until', fmtDate(i.valid_until)], ['Sightings', i.sighting_count], ['Tags', i.tags?.join(', ')], ['Techniques', <Mitre key="m" ids={i.mitre_techniques} />],
              ['Geo', i.geo?.country ? `${i.geo.country} (${i.geo.source})` : 'unknown'], ['Description', i.description]]} />
            {i.is_demo && <Note tone="orange">Demonstration indicator (RFC 5737 / RFC 2606 values).</Note>}
            <div className="flex flex-wrap gap-2">
              {can('intel:execute') && <Busy busy={enrich.busy} className="btn-primary" onClick={async () => { await enrich.run(); full.reload(); onChanged() }}><Sparkles size={14} />Enrich with connectors</Busy>}
              {can('intel:write') && ['active', 'false_positive', 'revoked'].filter((s) => s !== i.status).map((s) => (
                <button key={s} className="btn-ghost" onClick={async () => { await patch.run(s); full.reload(); onChanged() }}>Mark {s.replace('_', ' ')}</button>
              ))}
            </div>
            <ErrorBox error={enrich.error || patch.error} />
            {enrich.result && <Json value={enrich.result} />}
          </div>
          <div className="space-y-3">
            <div className="label">Enrichment</div><Json value={i.enrichment || {}} />
            {full.data?.sightings && (<><div className="label">Recent sightings</div>
              {!full.data.sightings.length ? <Empty>No sightings in local telemetry.</Empty> : (
                <table className="tbl"><tbody>{full.data.sightings.slice(0, 15).map((s: any) => <tr key={s.event_id + s.field}><td className="text-[11.5px]">{fmtDate(s.ts)}</td><td>{s.host}</td><td>{s.user}</td><td className="mono text-graphite-400">event {s.event_id}</td><td>{s.source}/{s.category}</td><td>{s.field}</td></tr>)}</tbody></table>
              )}</>)}
            {full.data?.history?.length > 0 && <><div className="label">History</div><Json value={full.data.history} /></>}
          </div>
        </div>
      )}
    </Modal>
  )
}

function AddIndicator({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({ value: '', confidence: 60, tags: '', description: '', threat_actor: '', malware_family: '', mitre: '', ttl_days: '', tlp: 'amber' })
  const a = useAction(() => api.post('/intel/indicators', {
    value: f.value, confidence: Number(f.confidence), tags: splitList(f.tags), description: f.description, threat_actor: f.threat_actor,
    malware_family: f.malware_family, mitre_techniques: splitList(f.mitre), tlp: f.tlp, ...(f.ttl_days ? { ttl_days: Number(f.ttl_days) } : {}),
  }))
  return (
    <Modal open={open} onClose={onClose} title="Add indicator">
      <div className="grid grid-cols-2 gap-3">
        <Field label="Value (defanged accepted)" className="col-span-2"><input className="input mono" value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} /></Field>
        <Field label="Confidence"><input className="input" type="number" min={0} max={100} value={f.confidence} onChange={(e) => setF({ ...f, confidence: Number(e.target.value) })} /></Field>
        <Field label="TLP"><select className="input" value={f.tlp} onChange={(e) => setF({ ...f, tlp: e.target.value })}>{['clear', 'green', 'amber', 'amber+strict', 'red'].map((t) => <option key={t}>{t}</option>)}</select></Field>
        <Field label="Threat actor"><input className="input" value={f.threat_actor} onChange={(e) => setF({ ...f, threat_actor: e.target.value })} /></Field>
        <Field label="Malware family"><input className="input" value={f.malware_family} onChange={(e) => setF({ ...f, malware_family: e.target.value })} /></Field>
        <Field label="Tags (comma)"><input className="input" value={f.tags} onChange={(e) => setF({ ...f, tags: e.target.value })} /></Field>
        <Field label="ATT&CK techniques"><input className="input" placeholder="T1071.001" value={f.mitre} onChange={(e) => setF({ ...f, mitre: e.target.value })} /></Field>
        <Field label="TTL days (blank = default)"><input className="input" value={f.ttl_days} onChange={(e) => setF({ ...f, ttl_days: e.target.value })} /></Field>
        <Field label="Description" className="col-span-2"><textarea className="input" rows={2} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
      </div>
      <div className="mt-3"><ErrorBox error={a.error} /></div>
      <div className="flex justify-end mt-3"><Busy busy={a.busy} className="btn-primary" onClick={async () => { if (await a.run()) onDone() }}>Save</Busy></div>
    </Modal>
  )
}

function Analyze({ initial }: { initial: string }) {
  const [v, setV] = useState(initial)
  const a = useAction((x: string) => api.post('/intel/analyze', { value: x }))
  useEffect(() => { if (initial) { setV(initial); a.run(initial) } }, [initial]) // eslint-disable-line
  const r = a.result as any
  return (
    <div className="space-y-4">
      <Panel title="Analyse an observable">
        <div className="flex gap-2"><input className="input mono" value={v} onChange={(e) => setV(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && a.run(v)} placeholder="IP, domain, URL, hash, email (defanged forms accepted)" /><Busy busy={a.busy} className="btn-primary" onClick={() => a.run(v)}>Analyse</Busy></div>
        <p className="text-[11.5px] text-graphite-400 mt-2">Local analysis only: no external lookup is performed here. Use Enrich on a stored indicator to query configured connectors.</p>
      </Panel>
      <ErrorBox error={a.error} />
      {r && (
        <div className="grid md:grid-cols-2 gap-4">
          <Panel title="Verdict">
            <KV items={[['Type', r.type], ['Normalised', <span key="n" className="mono">{r.value}</span>], ['Defanged', <span key="d" className="mono">{r.defanged}</span>], ['Heuristic score', <ScoreBar key="s" v={r.heuristic_score} />],
              ['Known indicator', r.known_indicator ? `#${r.known_indicator.id} risk ${r.known_indicator.risk_score} (${r.known_indicator.status})` : 'not in the intelligence base'], ['Telemetry hits', r.telemetry_hits?.length ?? 0]]} />
            <div className="mt-3"><Note>{r.note}</Note></div>
          </Panel>
          <Panel title="Local analysis"><Json value={r.local_analysis} /></Panel>
          {r.telemetry_hits?.length > 0 && <Panel title="Telemetry hits" className="md:col-span-2"><Json value={r.telemetry_hits} /></Panel>}
          <Panel title="Hunting queries (KQL)" className="md:col-span-2">{Object.entries(r.kql || {}).map(([k, q]) => <div key={k} className="mb-3"><div className="label">{k}</div><Json value={q} /></div>)}</Panel>
        </div>
      )}
    </div>
  )
}

function Extract() {
  const { can } = useAuth()
  const [text, setText] = useState('')
  const [imp, setImp] = useState(false)
  const [src, setSrc] = useState('report')
  const a = useAction(() => api.post('/intel/extract', { text, import: imp, source: src }))
  const r = a.result as any
  return (
    <div className="grid md:grid-cols-2 gap-4">
      <Panel title="Report text">
        <textarea className="input mono h-80" value={text} onChange={(e) => setText(e.target.value)} placeholder="Paste a threat report, email or advisory. Defanged IOCs (hxxp, [.]) are recognised." />
        <div className="flex items-center gap-3 mt-3">
          {can('intel:write') && <label className="flex items-center gap-1.5 text-[12.5px]"><input type="checkbox" checked={imp} onChange={(e) => setImp(e.target.checked)} />Import into the base</label>}
          {imp && <input className="input w-40" value={src} onChange={(e) => setSrc(e.target.value)} placeholder="source label" />}
          <div className="flex-1" /><Busy busy={a.busy} className="btn-primary" onClick={() => a.run()}>Extract</Busy>
        </div>
      </Panel>
      <Panel title={`Extracted indicators${r ? ` (${r.indicators.length})` : ''}`}>
        <ErrorBox error={a.error} />
        {r && (r.indicators.length ? <table className="tbl"><tbody>{r.indicators.map((i: any) => <tr key={i.type + i.value}><td><Badge tone="blue">{i.type}</Badge></td><td className="mono break-all">{i.value}</td></tr>)}</tbody></table> : <Empty>No indicators found.</Empty>)}
        {r?.imported && <div className="mt-3"><Note>Imported: {JSON.stringify(r.imported)}</Note></div>}
      </Panel>
    </div>
  )
}

function ImportExport() {
  const { can } = useAuth()
  const [fmt, setFmt] = useState('stix')
  const [src, setSrc] = useState('upload')
  const [file, setFile] = useState<File | null>(null)
  const imp = useAction(async () => { const fd = new FormData(); fd.append('file', file!); return api.upload(`/intel/import${qs({ fmt, source: src })}`, fd) })
  const [ef, setEf] = useState('stix')
  const [minScore, setMinScore] = useState('0')
  const exp = useAction(() => api.download(`/intel/export${qs({ fmt: ef, min_score: minScore })}`, `onx-iocs.${ef === 'stix' ? 'json' : ef}`))
  return (
    <div className="grid md:grid-cols-2 gap-4">
      <Panel title="Import">
        {!can('intel:write') ? <Empty>Requires intel:write.</Empty> : <div className="space-y-3">
          <Field label="Format"><select className="input" value={fmt} onChange={(e) => setFmt(e.target.value)}><option value="stix">STIX 2.1 bundle (JSON)</option><option value="misp">MISP event (JSON)</option><option value="csv">CSV (value,type,...)</option><option value="text">Free text</option></select></Field>
          <Field label="Source label"><input className="input" value={src} onChange={(e) => setSrc(e.target.value)} /></Field>
          <input type="file" className="text-[12.5px]" onChange={(e) => setFile(e.target.files?.[0] || null)} />
          <Busy busy={imp.busy} disabled={!file} className="btn-primary" onClick={() => imp.run()}><Upload size={14} />Import</Busy>
          <ErrorBox error={imp.error} />{imp.result && <Json value={imp.result} />}
        </div>}
      </Panel>
      <Panel title="Export">
        <div className="space-y-3">
          <Field label="Format"><select className="input" value={ef} onChange={(e) => setEf(e.target.value)}><option value="stix">STIX 2.1</option><option value="csv">CSV</option><option value="json">JSON</option></select></Field>
          <Field label="Minimum risk score"><input className="input" value={minScore} onChange={(e) => setMinScore(e.target.value)} /></Field>
          <Busy busy={exp.busy} className="btn-primary" onClick={() => exp.run()}><Download size={14} />Download active indicators</Busy>
          <ErrorBox error={exp.error} />
        </div>
      </Panel>
    </div>
  )
}

function Kql() {
  const [vals, setVals] = useState('')
  const [platform, setPlatform] = useState('defender')
  const [lookback, setLookback] = useState('7d')
  const a = useAction(() => api.post('/intel/kql', { values: splitList(vals), platform, lookback }))
  const r = a.result as any
  return (
    <div className="grid md:grid-cols-[360px_1fr] gap-4">
      <Panel title="Inputs">
        <textarea className="input mono h-48" value={vals} onChange={(e) => setVals(e.target.value)} placeholder="One IOC per line (IPs, domains, URLs, hashes)" />
        <div className="grid grid-cols-2 gap-2 mt-3">
          <Field label="Platform"><select className="input" value={platform} onChange={(e) => setPlatform(e.target.value)}><option value="defender">Defender XDR</option><option value="sentinel">Microsoft Sentinel</option></select></Field>
          <Field label="Lookback"><input className="input" value={lookback} onChange={(e) => setLookback(e.target.value)} /></Field>
        </div>
        <Busy busy={a.busy} className="btn-primary mt-3 w-full" onClick={() => a.run()}>Generate</Busy>
      </Panel>
      <Panel title="Queries">
        <ErrorBox error={a.error} />
        {r ? Object.entries(r.queries || {}).map(([k, q]) => <div key={k} className="mb-3"><div className="flex justify-between"><span className="label">{k}</span><button className="text-[11px] text-cyan-400" onClick={() => navigator.clipboard.writeText(String(q))}>copy</button></div><Json value={q} /></div>) : <Empty>Queries appear here.</Empty>}
      </Panel>
    </div>
  )
}

function Feeds() {
  const { can } = useAuth()
  const feeds = useApi<any[]>('/intel/feeds', { refreshOn: ['intel'] })
  const [f, setF] = useState({ name: '', feed_type: 'stix', url: '', default_confidence: 60, default_ttl_days: 90, tlp: 'amber' })
  const add = useAction(() => api.post('/intel/feeds', { ...f, enabled: true }))
  const [msg, setMsg] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  return (
    <div className="grid xl:grid-cols-[1fr_360px] gap-4">
      <Panel title="Configured feeds" bodyClass="p-0">
        <div className="p-3"><ErrorBox error={feeds.error || err} />{msg && <Note>{msg}</Note>}</div>
        {!feeds.data?.length ? <Empty>No feeds configured.</Empty> : (
          <table className="tbl"><thead><tr><th>Name</th><th>Type</th><th>URL</th><th>Last pull</th><th>Status</th><th>IOCs</th><th /></tr></thead><tbody>{feeds.data.map((x) => (
            <tr key={x.id}><td>{x.name}</td><td>{x.feed_type}</td><td className="mono max-w-[260px] truncate">{x.url}</td><td className="text-[11.5px]">{ago(x.last_pull) || 'never'}</td><td className="text-[11.5px]">{x.last_status}</td><td className="tabular-nums">{x.indicator_count}</td>
              <td className="whitespace-nowrap">{can('intel:execute') && <button className="btn-ghost" onClick={async () => { setErr(null); try { setMsg(JSON.stringify(await api.post(`/intel/feeds/${x.id}/pull`))); feeds.reload() } catch (e) { setErr((e as Error).message) } }}>Pull now</button>}
                {can('intel:admin') && <button className="btn-ghost ml-1" onClick={async () => { await api.del(`/intel/feeds/${x.id}`); feeds.reload() }}>Delete</button>}</td></tr>
          ))}</tbody></table>
        )}
      </Panel>
      {can('intel:admin') && (
        <Panel title="Add feed">
          <div className="space-y-2.5">
            <Field label="Name"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
            <Field label="Type"><select className="input" value={f.feed_type} onChange={(e) => setF({ ...f, feed_type: e.target.value })}>{['stix', 'misp', 'csv', 'text'].map((t) => <option key={t}>{t}</option>)}</select></Field>
            <Field label="URL (https)"><input className="input mono" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} /></Field>
            <div className="grid grid-cols-3 gap-2">
              <Field label="Confidence"><input className="input" type="number" value={f.default_confidence} onChange={(e) => setF({ ...f, default_confidence: Number(e.target.value) })} /></Field>
              <Field label="TTL days"><input className="input" type="number" value={f.default_ttl_days} onChange={(e) => setF({ ...f, default_ttl_days: Number(e.target.value) })} /></Field>
              <Field label="TLP"><input className="input" value={f.tlp} onChange={(e) => setF({ ...f, tlp: e.target.value })} /></Field>
            </div>
            <ErrorBox error={add.error} />
            <Busy busy={add.busy} className="btn-primary w-full" onClick={async () => { if (await add.run()) feeds.reload() }}>Add feed</Busy>
          </div>
        </Panel>
      )}
    </div>
  )
}

function Infra() {
  const q = useApi<any[]>('/intel/infrastructure', { refreshOn: ['intel'] })
  return (
    <Panel title="Suspicious infrastructure (ranked)" bodyClass="p-0">
      <ErrorBox error={q.error} />
      {!q.data?.length ? <Empty /> : (
        <table className="tbl"><thead><tr><th>Type</th><th>Value</th><th>Risk</th><th>Actor</th><th>Why</th><th>First seen</th></tr></thead><tbody>{q.data.map((x) => (
          <tr key={x.id}><td><Badge tone="blue">{x.type}</Badge></td><td className="mono">{x.value}</td><td className="w-28"><ScoreBar v={x.risk_score} /></td><td>{x.threat_actor}</td><td className="text-[12px] text-graphite-200">{x.reasons.join('; ')}</td><td className="text-[11.5px] text-graphite-400">{fmtDate(x.first_seen)}</td></tr>
        ))}</tbody></table>
      )}
    </Panel>
  )
}

function Trends() {
  const [days, setDays] = useState(30)
  const q = useApi<any>(`/intel/trends?days=${days}`, { refreshOn: ['intel'] })
  const d = q.data
  const types = d ? Array.from(new Set(d.new_by_day.flatMap((r: any) => Object.keys(r).filter((k) => k !== 'day')))) as string[] : []
  const palette = ['#2f7bff', '#22d3ee', '#ff7a1a', '#f5c542', '#2ecc8f', '#b47cff', '#ff3b5c']
  return (
    <div className="space-y-4">
      <div className="flex gap-2">{[7, 30, 90].map((n) => <button key={n} className={n === days ? 'btn-primary' : 'btn-ghost'} onClick={() => setDays(n)}>{n} days</button>)}</div>
      <ErrorBox error={q.error} />
      {d && (
        <div className="grid xl:grid-cols-2 gap-4">
          <Panel title="New indicators per day by type">{d.new_by_day.length ? <TrendArea data={d.new_by_day} x="day" keys={types.map((t, i) => ({ key: t, color: palette[i % palette.length] }))} /> : <Empty />}</Panel>
          <Panel title="Sightings per day">{d.sightings_by_day.length ? <TrendArea data={d.sightings_by_day} x="day" keys={[{ key: 'count', color: '#ff7a1a', label: 'sightings' }]} /> : <Empty />}</Panel>
          <Panel title="Top threat actors">{d.top_actors.length ? <Bars horizontal data={d.top_actors.map(([a, n]: any) => ({ a, n }))} x="a" y="n" /> : <Empty />}</Panel>
          <Panel title="Top malware families">{d.top_families.length ? <Bars horizontal data={d.top_families.map(([a, n]: any) => ({ a, n }))} x="a" y="n" color="#22d3ee" /> : <Empty />}</Panel>
        </div>
      )}
    </div>
  )
}
