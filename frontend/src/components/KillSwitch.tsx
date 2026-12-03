import { Power } from 'lucide-react'
import { useState } from 'react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useApi } from '../lib/hooks'
import { ErrorBox, Modal } from './ui'

export function KillSwitch() {
  const { can } = useAuth()
  const st = useApi<any>('/system/status', { refreshOn: ['system'] })
  const [open, setOpen] = useState(false)
  const [reason, setReason] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const engaged = !!st.data?.kill_switch
  const toggle = async () => {
    setErr(null)
    try { await api.post('/settings/kill-switch', { engaged: !engaged, reason }); setOpen(false); setReason(''); st.reload() } catch (e) { setErr((e as Error).message) }
  }
  return (
    <>
      <button onClick={() => setOpen(true)} className={engaged ? 'btn-danger' : 'btn-ghost'} disabled={engaged ? !can('settings:admin') : !can('agents:read')}
        title={engaged ? 'Release requires settings:admin' : 'Immediately stop all agent runs, missions and tool executions'}>
        <Power size={14} />{engaged ? 'Kill switch engaged' : 'Agent kill switch'}
      </button>
      <Modal open={open} onClose={() => setOpen(false)} title={engaged ? 'Release the kill switch' : 'Engage the kill switch'}>
        <p className="text-graphite-200 mb-3">{engaged
          ? 'Agents, missions, workflows and tool executions will be allowed to run again.'
          : 'All running agent runs, missions and tool executions stop at their next checkpoint, and new ones are refused until an administrator releases the switch.'}</p>
        <input className="input mb-3" placeholder="Reason (audited)" value={reason} onChange={(e) => setReason(e.target.value)} />
        <ErrorBox error={err} />
        <div className="flex justify-end gap-2 mt-3"><button className="btn-ghost" onClick={() => setOpen(false)}>Cancel</button><button className={engaged ? 'btn-primary' : 'btn-danger'} onClick={toggle}>{engaged ? 'Release' : 'Engage'}</button></div>
      </Modal>
    </>
  )
}
