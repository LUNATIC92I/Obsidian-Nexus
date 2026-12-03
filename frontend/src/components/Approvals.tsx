import { Check, X } from 'lucide-react'
import { useState } from 'react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago } from '../lib/format'
import { useApi } from '../lib/hooks'
import { Badge, Empty, ErrorBox, Json, Sev, Status } from './ui'

/** Four-eyes approval queue. The backend refuses self-approval; the UI shows the reason it returns. */
export function ApprovalQueue({ status = 'pending', compact }: { status?: string; compact?: boolean }) {
  const { can, me } = useAuth()
  const q = useApi<any[]>(`/approvals?status=${status}`, { refreshOn: ['approvals', 'tools', 'missions', 'workflows'] })
  const [err, setErr] = useState<string | null>(null)
  const [note, setNote] = useState<Record<number, string>>({})
  const [open, setOpen] = useState<number | null>(null)
  const decide = async (id: number, approve: boolean) => {
    setErr(null)
    try { await api.post(`/approvals/${id}/decision`, { approve, note: note[id] || '' }); q.reload() } catch (e) { setErr((e as Error).message) }
  }
  return (
    <div className="space-y-2">
      <ErrorBox error={err || q.error} />
      {!q.data?.length && <Empty>{status === 'pending' ? 'Nothing is waiting for approval.' : 'No approvals.'}</Empty>}
      {q.data?.map((a) => (
        <div key={a.id} className="rounded-md border border-graphite-700 bg-ink/60 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mono text-graphite-400">#{a.id}</span><Badge tone="blue">{a.kind.replace(/_/g, ' ')}</Badge><Sev s={a.impact === 'critical' ? 'critical' : a.impact} /><Status s={a.status} />
            <span className="text-graphite-400 text-[11px] ml-auto">requested by {a.requested_by} · {ago(a.created_at)}</span>
          </div>
          <div className="mt-1.5 text-graphite-100">{a.summary}</div>
          {!compact && <button className="text-[11px] text-cyan-400 mt-1" onClick={() => setOpen(open === a.id ? null : a.id)}>{open === a.id ? 'hide' : 'show'} payload</button>}
          {open === a.id && <Json value={a.payload} className="mt-2" />}
          {a.status === 'pending' && can('approvals:approve') && (
            <div className="flex flex-wrap items-center gap-2 mt-2">
              <input className="input flex-1 min-w-[160px]" placeholder="Decision note (recorded in the audit log)" value={note[a.id] || ''} onChange={(e) => setNote({ ...note, [a.id]: e.target.value })} />
              <button className="btn-primary" disabled={a.requested_by === me?.username} title={a.requested_by === me?.username ? 'You cannot approve your own request' : ''} onClick={() => decide(a.id, true)}><Check size={14} />Approve</button>
              <button className="btn-ghost" onClick={() => decide(a.id, false)}><X size={14} />Reject</button>
            </div>
          )}
          {a.decided_by && <div className="text-[11.5px] text-graphite-400 mt-1">decided by {a.decided_by} {ago(a.decided_at)}{a.decision_note ? `: ${a.decision_note}` : ''}</div>}
        </div>
      ))}
    </div>
  )
}
