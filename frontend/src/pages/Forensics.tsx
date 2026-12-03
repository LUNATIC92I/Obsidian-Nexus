import { Download, FileSearch, ShieldCheck, Upload } from 'lucide-react'
import { useState } from 'react'
import { AgentButton } from '../components/AgentButton'
import { AnalysisView } from '../components/AnalysisView'
import { Busy, Demo, Empty, ErrorBox, Field, KV, Modal, Note, PageHeader, Panel, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

export default function Forensics() {
  const { can } = useAuth()
  const list = useApi<any[]>('/forensics/evidence')
  const [up, setUp] = useState(false)
  const [open, setOpen] = useState<number | null>(null)
  const [host, setHost] = useState('')
  return (
    <div>
      <PageHeader title="Digital Forensics" subtitle="Evidence intake to write-once storage with MD5, SHA-1 and SHA-256, a hash-chained chain of custody, integrity verification, static analysis and host timelines."
        actions={can('forensics:write') && <button className="btn-primary" onClick={() => setUp(true)}><Upload size={14} />Add evidence</button>} />
      <ErrorBox error={list.error} />
      <div className="grid xl:grid-cols-[1fr_360px] gap-4">
        <Panel title="Evidence" bodyClass="p-0">
          {!list.data?.length ? <Empty>No evidence collected.</Empty> : (
            <table className="tbl"><thead><tr><th>ID</th><th>Name</th><th>SHA-256</th><th>Size</th><th>Source host</th><th>Case</th><th>Collected</th><th>Verdict</th></tr></thead><tbody>{list.data.map((e) => (
              <tr key={e.id} className="cursor-pointer" onClick={() => setOpen(e.id)}><td className="mono">#{e.id}</td><td>{e.name} <Demo on={e.is_demo} /></td><td className="mono text-[11px]">{e.sha256.slice(0, 20)}…</td><td className="tabular-nums">{e.size}</td><td>{e.source_host}</td><td>{e.case_id ? `#${e.case_id}` : ''}</td><td className="text-[11.5px]">{e.collected_by} · {fmtDate(e.collected_at)}</td><td>{e.analysis?.verdict ?? ''}</td></tr>
            ))}</tbody></table>
          )}
        </Panel>
        <Panel title="Host timeline (forensics agent)">
          <div className="space-y-2">
            <input className="input" placeholder="host name, e.g. ws-03" value={host} onChange={(e) => setHost(e.target.value)} />
            {host && <AgentButton agent="forensics" action="host_timeline" params={{ entity_type: 'host', value: host }} label={`Build timeline for ${host}`} />}
            <p className="text-[11.5px] text-graphite-400">Builds an ordered timeline from all telemetry for the host and records it on the agent's decision trace. The SOC Investigation view offers the interactive version.</p>
            {list.data?.length ? <AgentButton agent="forensics" action="verify_evidence" params={{ evidence_ids: list.data.map((e) => e.id) }} label="Verify all evidence integrity" /> : null}
          </div>
        </Panel>
      </div>
      <Intake open={up} onClose={() => setUp(false)} onDone={(id) => { setUp(false); list.reload(); setOpen(id) }} />
      <EvidenceDetail id={open} onClose={() => setOpen(null)} onChanged={list.reload} />
    </div>
  )
}

function Intake({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (id: number) => void }) {
  const cases = useApi<any[]>(open ? '/cases' : null)
  const [file, setFile] = useState<File | null>(null)
  const [f, setF] = useState({ description: '', source_host: '', case_id: '' })
  const a = useAction(async () => {
    const fd = new FormData(); fd.append('file', file!); fd.append('description', f.description); fd.append('source_host', f.source_host); if (f.case_id) fd.append('case_id', f.case_id)
    return api.upload('/forensics/evidence', fd)
  })
  return (
    <Modal open={open} onClose={onClose} title="Evidence intake">
      <div className="space-y-3">
        <input type="file" className="text-[12.5px]" onChange={(e) => setFile(e.target.files?.[0] || null)} />
        <Field label="Description"><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <Field label="Source host"><input className="input" value={f.source_host} onChange={(e) => setF({ ...f, source_host: e.target.value })} /></Field>
        <Field label="Case"><select className="input" value={f.case_id} onChange={(e) => setF({ ...f, case_id: e.target.value })}><option value="">none</option>{cases.data?.map((c) => <option key={c.id} value={c.id}>#{c.id} {c.title}</option>)}</select></Field>
        <Note>The file is hashed on receipt, stored write-once, and a "collected" custody entry is recorded. It is never executed.</Note>
        <ErrorBox error={a.error} />
        <div className="flex justify-end"><Busy busy={a.busy} disabled={!file} className="btn-primary" onClick={async () => { const r: any = await a.run(); if (r) onDone(r.id) }}>Collect</Busy></div>
      </div>
    </Modal>
  )
}

function EvidenceDetail({ id, onClose, onChanged }: { id: number | null; onClose: () => void; onChanged: () => void }) {
  const { can } = useAuth()
  const q = useApi<any>(id ? `/forensics/evidence/${id}` : null)
  const [tab, setTab] = useState<'analysis' | 'custody'>('analysis')
  const verify = useAction(() => api.post(`/forensics/evidence/${id}/verify`))
  const analyze = useAction(() => api.post(`/forensics/evidence/${id}/analyze`))
  const [purpose, setPurpose] = useState('')
  const dl = useAction(() => api.download(`/forensics/evidence/${id}/download`, q.data?.name || 'evidence.bin', 'POST', { purpose }))
  const e = q.data
  const v = verify.result as any
  return (
    <Modal open={!!id} onClose={onClose} title={e ? `Evidence #${e.id}: ${e.name}` : 'Evidence'} wide>
      <ErrorBox error={q.error || verify.error || analyze.error || dl.error} />
      {e && (
        <div className="space-y-4">
          <div className="grid md:grid-cols-2 gap-4">
            <KV items={[['Size', `${e.size} bytes`], ['MIME', e.mime], ['SHA-256', <span key="s" className="mono text-[11px] break-all">{e.sha256}</span>], ['MD5', <span key="m" className="mono text-[11px]">{e.md5}</span>], ['Source host', e.source_host], ['Collected', `${e.collected_by}, ${fmtDate(e.collected_at)}`], ['Storage', <span key="k" className="mono text-[10.5px] break-all">{e.storage_key}</span>], ['Description', e.description]]} />
            <div className="space-y-2">
              <div className="flex flex-wrap gap-2">
                {can('forensics:execute') && <Busy busy={verify.busy} className="btn-ghost" onClick={async () => { await verify.run(); q.reload() }}><ShieldCheck size={14} />Verify integrity</Busy>}
                {can('forensics:execute') && <Busy busy={analyze.busy} className="btn-ghost" onClick={async () => { await analyze.run(); q.reload(); onChanged() }}><FileSearch size={14} />Re-run static analysis</Busy>}
              </div>
              {v && <div className={`rounded-md border p-2 text-[12.5px] ${v.content_intact && v.custody_chain_intact ? 'border-ok/50 bg-ok/5' : 'border-crit/50 bg-crit/5'}`}>Content {v.content_intact ? 'intact' : 'MODIFIED'} · custody chain {v.custody_chain_intact ? 'intact' : 'BROKEN'}<div className="mono text-[10.5px] text-graphite-400 break-all">observed {v.observed_sha256}</div></div>}
              {can('forensics:read') && <div className="flex gap-2"><input className="input" placeholder="Purpose of export (recorded in custody)" value={purpose} onChange={(x) => setPurpose(x.target.value)} /><Busy busy={dl.busy} disabled={purpose.length < 3} className="btn-ghost" onClick={() => dl.run()}><Download size={14} />Export</Busy></div>}
            </div>
          </div>
          <Tabs value={tab} onChange={setTab} tabs={[{ key: 'analysis', label: 'Static analysis' }, { key: 'custody', label: `Chain of custody (${e.custody?.length ?? 0})` }]} />
          {tab === 'analysis' && (e.analysis && Object.keys(e.analysis).length ? <AnalysisView a={e.analysis} /> : <Empty>Not analysed.</Empty>)}
          {tab === 'custody' && (
            <table className="tbl"><thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Note</th><th>Hash</th></tr></thead><tbody>{e.custody?.map((c: any) => (
              <tr key={c.id}><td className="text-[11.5px] whitespace-nowrap">{fmtDate(c.ts)}</td><td>{c.actor}</td><td>{c.action}</td><td className="text-[12px]">{c.note}</td><td className="mono text-[10.5px]">{c.hash?.slice(0, 16)}…</td></tr>
            ))}</tbody></table>
          )}
        </div>
      )}
    </Modal>
  )
}
