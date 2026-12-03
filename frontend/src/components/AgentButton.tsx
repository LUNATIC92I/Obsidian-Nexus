import { Bot } from 'lucide-react'
import { useState } from 'react'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { useAction } from '../lib/hooks'
import { RunTrace } from '../pages/AgentCenter'
import { Busy, ErrorBox, Modal } from './ui'

/** Runs one agent action synchronously and shows its decision trace. */
export function AgentButton({ agent, action, params, label }: { agent: string; action: string; params: Record<string, unknown>; label: string }) {
  const { can } = useAuth()
  const [open, setOpen] = useState(false)
  const a = useAction(() => api.post(`/agents/${agent}/run`, { action, params, background: false }))
  if (!can('agents:execute')) return null
  return (
    <>
      <Busy busy={a.busy} className="btn-ghost" onClick={async () => { setOpen(true); await a.run() }}><Bot size={14} />{label}</Busy>
      <Modal open={open} onClose={() => setOpen(false)} title={`${agent} · ${action}`} wide>
        <ErrorBox error={a.error} />
        {a.busy && <div className="text-graphite-300">Running…</div>}
        {a.result ? <RunTrace run={a.result} /> : null}
      </Modal>
    </>
  )
}
