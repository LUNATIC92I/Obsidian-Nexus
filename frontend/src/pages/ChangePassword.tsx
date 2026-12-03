import { Hexagon, KeyRound } from 'lucide-react'
import { useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import { Busy, ErrorBox, Field } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'

/** Forced password change: the API refuses every other endpoint until it is done. */
export default function ChangePassword() {
  const { me, reload, logout } = useAuth()
  const nav = useNavigate()
  const [f, setF] = useState({ current_password: '', new_password: '', confirm: '' })
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  if (!me) return <Navigate to="/login" replace />
  if (!me.must_change_password) return <Navigate to="/" replace />

  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setErr(null)
    if (f.new_password !== f.confirm) { setErr('The new passwords do not match'); return }
    setBusy(true)
    try {
      await api.post('/auth/password', { current_password: f.current_password, new_password: f.new_password })
      await reload()
      nav('/', { replace: true })
    } catch (e2) { setErr((e2 as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="h-full flex items-center justify-center grid-bg">
      <form onSubmit={submit} className="panel w-[400px] p-7">
        <div className="flex items-center gap-3 mb-5">
          <Hexagon size={30} className="text-cyan-400" strokeWidth={1.5} />
          <div><div className="tracking-[0.28em] text-white font-semibold">OBSIDIAN NEXUS</div><div className="text-[11px] text-graphite-300">Signed in as {me.username}</div></div>
        </div>
        <p className="text-[12.5px] text-graphite-200 mb-4">Your password was set at bootstrap or by an administrator. Choose a new one to continue.</p>
        <div className="space-y-3">
          <Field label="Current password"><input className="input" type="password" autoFocus autoComplete="current-password" value={f.current_password} onChange={(e) => setF({ ...f, current_password: e.target.value })} /></Field>
          <Field label="New password"><input className="input" type="password" autoComplete="new-password" value={f.new_password} onChange={(e) => setF({ ...f, new_password: e.target.value })} /></Field>
          <Field label="Confirm new password"><input className="input" type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} /></Field>
          <ErrorBox error={err} />
          <Busy busy={busy} className="btn-primary w-full py-2"><KeyRound size={14} />Change password</Busy>
          <button type="button" className="btn-ghost w-full" onClick={() => logout()}>Sign out</button>
        </div>
        <p className="text-[11px] text-graphite-400 mt-5">At least 12 characters, with three of: lower case, upper case, digits, symbols. Your other sessions are signed out.</p>
      </form>
    </div>
  )
}
