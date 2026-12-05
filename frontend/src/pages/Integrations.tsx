import { ExternalLink, PlugZap, RefreshCw, Search, Settings2 } from 'lucide-react'
import { useState } from 'react'
import { Badge, Busy, Empty, ErrorBox, Field, Json, Modal, Note, PageHeader, Status } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

const LEVEL_HELP: Record<string, string> = {
  implemented: 'Calls the vendor API directly with the documented endpoints.',
  partial: 'Some capabilities implemented; others listed in the notes are not.',
  ingest_only: 'No public pull API used: receives events pushed to ONX (syslog/CEF or webhook ingestion).',
  planned: 'Not implemented. Listed for roadmap visibility; it cannot be enabled.',
}

export default function Integrations() {
  const q = useApi<any[]>('/integrations', { refreshOn: ['jobs'] })
  const [cat, setCat] = useState('')
  const [sel, setSel] = useState<any | null>(null)
  const cats = Array.from(new Set((q.data ?? []).map((c) => c.category)))
  const rows = (q.data ?? []).filter((c) => !cat || c.category === cat)
  return (
    <div>
      <PageHeader title="Integrations Hub" subtitle="Connectors for intelligence sources, SIEM/XDR, identity, case management, network and security tooling. Each shows its real implementation level. Secrets are encrypted at rest and never returned by the API." />
      <div className="flex gap-1 mb-3 flex-wrap">{['', ...cats].map((c) => <button key={c} className={c === cat ? 'btn-primary' : 'btn-ghost'} onClick={() => setCat(c)}>{c ? c.replace(/_/g, ' ') : 'all'}</button>)}</div>
      <ErrorBox error={q.error} />
      <div className="grid md:grid-cols-2 xl:grid-cols-4 gap-3">
        {rows.map((c) => (
          <button key={c.key} onClick={() => setSel(c)} className="panel p-4 text-left hover:border-graphite-500 transition">
            <div className="flex justify-between gap-2"><span className="text-white font-medium">{c.name}</span><Status s={c.level} /></div>
            <div className="text-[11.5px] text-graphite-400 mt-0.5">{c.category.replace(/_/g, ' ')}</div>
            <div className="flex flex-wrap gap-1 mt-2">{c.capabilities.map((x: string) => <Badge key={x} tone="blue">{x}</Badge>)}</div>
            <div className="flex items-center gap-2 mt-3 text-[11.5px]">{c.enabled ? <Badge tone="green">enabled</Badge> : <Badge>disabled</Badge>}<Status s={c.status} />{c.last_check && <span className="text-graphite-400">checked {ago(c.last_check)}</span>}</div>
          </button>
        ))}
      </div>
      <Connector c={sel} onClose={() => setSel(null)} onChanged={() => q.reload()} />
    </div>
  )
}

function Connector({ c, onClose, onChanged }: { c: any; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const [vals, setVals] = useState<Record<string, string>>({})
  const [enabled, setEnabled] = useState<boolean | null>(null)
  const [query, setQuery] = useState('')
  const save = useAction(() => {
    const values: Record<string, string> = {}
    Object.entries(vals).forEach(([k, v]) => { if (v !== '') values[k] = v })
    return api.put(`/integrations/${c.key}`, { values, enabled: enabled ?? c.enabled })
  })
  const test = useAction(() => api.post(`/integrations/${c.key}/test`))
  const sync = useAction(() => api.post(`/integrations/${c.key}/sync`))
  const qry = useAction(() => api.post(`/integrations/${c.key}/query`, { query }))
  const close = () => { setVals({}); setEnabled(null); test.setResult(null); sync.setResult(null); qry.setResult(null); onClose() }
  if (!c) return null
  const planned = c.level === 'planned'
  return (
    <Modal open={!!c} onClose={close} title={<span className="flex items-center gap-2"><PlugZap size={15} />{c.name} <Status s={c.level} /></span>} wide>
      <div className="grid md:grid-cols-2 gap-4">
        <div className="space-y-3">
          <Note>{LEVEL_HELP[c.level]}{c.notes ? ` ${c.notes}` : ''}</Note>
          {c.docs && <a href={c.docs} target="_blank" rel="noreferrer" className="text-cyan-400 text-[12px] inline-flex items-center gap-1">vendor API documentation <ExternalLink size={11} /></a>}
          <div className="text-[12px] text-graphite-300">Status: <Status s={c.status} /> {c.last_error && <span className="text-crit">{c.last_error}</span>}</div>
          {c.last_sync && <div className="text-[12px] text-graphite-300">Last sync {ago(c.last_sync)}: <span className="mono">{JSON.stringify(c.sync_stats)}</span></div>}
          {!planned && can('integrations:admin') && (
            <div className="space-y-2 border-t border-graphite-800 pt-3">
              <div className="label flex items-center gap-1"><Settings2 size={12} />Configuration</div>
              {c.fields.map((f: any) => (
                <Field key={f.name} label={`${f.label}${f.required ? ' *' : ''}${f.secret && c.secrets_set.includes(f.name) ? ' (set, leave blank to keep)' : ''}`}>
                  <input className="input mono" type={f.secret ? 'password' : 'text'} autoComplete="off" placeholder={f.secret ? '' : String(c.config?.[f.name] ?? f.default ?? '')} value={vals[f.name] ?? ''} onChange={(e) => setVals({ ...vals, [f.name]: e.target.value })} />
                  {f.help && <span className="text-[11px] text-graphite-400">{f.help}</span>}
                </Field>
              ))}
              <label className="flex items-center gap-1.5 text-[12.5px]"><input type="checkbox" checked={enabled ?? c.enabled} onChange={(e) => setEnabled(e.target.checked)} />enabled</label>
              <ErrorBox error={save.error} />
              <Busy busy={save.busy} className="btn-primary" onClick={async () => { if (await save.run()) { setVals({}); onChanged() } }}>Save</Busy>
            </div>
          )}
        </div>
        <div className="space-y-3">
          {!planned && can('integrations:execute') && (
            <>
              <div className="flex gap-2 flex-wrap">
                <Busy busy={test.busy} className="btn-ghost" onClick={async () => { await test.run(); onChanged() }}>Test connection</Busy>
                {c.capabilities.some((x: string) => ['pull_alerts', 'pull_indicators', 'pull_events', 'pull_assets'].includes(x)) && <Busy busy={sync.busy} className="btn-ghost" onClick={async () => { await sync.run(); onChanged() }}><RefreshCw size={13} />Sync now</Busy>}
              </div>
              <ErrorBox error={test.error || sync.error} />
              {test.result ? <Json value={test.result} /> : null}
              {sync.result ? <Note>Sync queued as job {(sync.result as any).job_id}. Progress appears in the live feed.</Note> : null}
              {c.capabilities.includes('query') && (
                <div className="space-y-2 border-t border-graphite-800 pt-3">
                  <div className="label flex items-center gap-1"><Search size={12} />Query (read-only, sent to the connected platform)</div>
                  <textarea className="input mono h-28" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="KQL for Sentinel / Defender advanced hunting" />
                  <Busy busy={qry.busy} className="btn-primary" onClick={() => qry.run()}>Run query</Busy>
                  <ErrorBox error={qry.error} />{qry.result ? <Json value={qry.result} /> : null}
                </div>
              )}
            </>
          )}
          {planned && <Empty>Planned connector: no implementation exists yet.</Empty>}
        </div>
      </div>
    </Modal>
  )
}
