import { ShieldCheck, ShieldX } from 'lucide-react'
import { useState } from 'react'
import { Busy, Empty, ErrorBox, Json, Modal, PageHeader, Panel, Status } from '../components/ui'
import { api, qs } from '../lib/api'
import { fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

export default function Audit() {
  const [f, setF] = useState({ actor: '', action: '', outcome: '' })
  const [ap, setAp] = useState(f)
  const [page, setPage] = useState(0)
  const size = 100
  const q = useApi<{ total: number; items: any[] }>(`/audit${qs({ ...ap, limit: size, offset: page * size })}`)
  const verify = useAction(() => api.get('/audit/verify'))
  const [open, setOpen] = useState<any | null>(null)
  const v = verify.result as any
  return (
    <div>
      <PageHeader title="Audit Logs" subtitle="Append-only, hash-chained record of every security-relevant action: authentication, configuration, approvals, agent and tool activity, data access. Each entry stores the SHA-256 of the previous one."
        actions={<Busy busy={verify.busy} className="btn-primary" onClick={() => verify.run()}><ShieldCheck size={14} />Verify chain integrity</Busy>} />
      <ErrorBox error={verify.error} />
      {v && <div className={`mb-4 rounded-md border p-3 flex items-center gap-2 ${v.valid ? 'border-ok/50 bg-ok/5' : 'border-crit/50 bg-crit/10'}`}>{v.valid ? <ShieldCheck size={16} className="text-ok" /> : <ShieldX size={16} className="text-crit" />}<span>{v.valid ? `Chain intact: ${v.entries} entries verified. Head ${String(v.head).slice(0, 16)}…` : `Chain broken at entry #${v.broken_at}: ${v.reason ?? 'hash mismatch'}. Investigate tampering.`}</span></div>}
      <div className="flex flex-wrap gap-2 mb-3">
        <input className="input w-44" placeholder="actor" value={f.actor} onChange={(e) => setF({ ...f, actor: e.target.value })} />
        <input className="input w-56" placeholder="action prefix, e.g. auth." value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })} />
        <select className="input w-36" value={f.outcome} onChange={(e) => setF({ ...f, outcome: e.target.value })}><option value="">any outcome</option><option>success</option><option>failure</option><option>denied</option></select>
        <button className="btn-ghost" onClick={() => { setPage(0); setAp(f) }}>Filter</button>
        <div className="flex-1" />
        <span className="text-graphite-400 self-center text-[12px]">{q.data?.total ?? 0} entries</span>
        <button className="btn-ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</button>
        <button className="btn-ghost" disabled={!q.data || (page + 1) * size >= q.data.total} onClick={() => setPage(page + 1)}>Next</button>
      </div>
      <ErrorBox error={q.error} />
      <Panel bodyClass="p-0 max-h-[700px] overflow-auto">
        {!q.data?.items.length ? <Empty /> : (
          <table className="tbl"><thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Outcome</th><th>IP</th><th>Hash</th></tr></thead><tbody>{q.data.items.map((e) => (
            <tr key={e.id} className="cursor-pointer" onClick={() => setOpen(e)}><td className="mono">{e.id}</td><td className="text-[11.5px] whitespace-nowrap">{fmtDate(e.ts)}</td><td>{e.actor}<span className="text-graphite-400 text-[11px]"> {e.actor_type !== 'user' ? `(${e.actor_type})` : ''}</span></td><td className="mono text-[12px]">{e.action}</td><td className="mono text-[11.5px]">{e.resource}</td><td><Status s={e.outcome} /></td><td className="mono text-[11.5px]">{e.ip}</td><td className="mono text-[10.5px] text-graphite-400">{e.hash.slice(0, 12)}</td></tr>
          ))}</tbody></table>
        )}
      </Panel>
      <Modal open={!!open} onClose={() => setOpen(null)} title={`Audit entry #${open?.id}`} wide>{open && <Json value={open} />}</Modal>
    </div>
  )
}
