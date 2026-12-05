import { Hexagon, KeyRound, Lock } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Navigate, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { Busy, ErrorBox, Field } from '../components/ui'
import { api, session } from '../lib/api'
import { useAuth } from '../lib/auth'

export default function Login() {
  const { me, reload } = useAuth()
  const nav = useNavigate()
  const loc = useLocation() as { state?: { from?: string } }
  const [u, setU] = useState('')
  const [p, setP] = useState('')
  const [code, setCode] = useState('')
  const [challenge, setChallenge] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [params] = useSearchParams()
  const [err, setErr] = useState<string | null>(params.get('sso_error'))
  const [sso, setSso] = useState<{ enabled: boolean; label: string | null } | null>(null)
  const [samlSso, setSamlSso] = useState<{ enabled: boolean; label: string | null } | null>(null)
  useEffect(() => {
    api.get('/auth/oidc/config').then(setSso).catch(() => setSso(null))
    api.get('/auth/saml/config').then(setSamlSso).catch(() => setSamlSso(null))
  }, [])
  if (me) return <Navigate to={loc.state?.from || '/'} replace />

  const finish = async (d: { access_token: string; refresh_token: string }) => {
    session.set({ access: d.access_token, refresh: d.refresh_token })
    await reload()
    nav(loc.state?.from || '/', { replace: true })
  }
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null)
    try {
      if (challenge) {
        await finish(await api.post('/auth/mfa/verify', { challenge, code }))
      } else {
        const d = await api.post('/auth/login', { username: u, password: p })
        if (d.mfa_required) setChallenge(d.challenge)
        else await finish(d)
      }
    } catch (e2) { setErr((e2 as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="h-full flex items-center justify-center grid-bg">
      <form onSubmit={submit} className="panel w-[380px] p-7">
        <div className="flex items-center gap-3 mb-6">
          <Hexagon size={30} className="text-cyan-400" strokeWidth={1.5} />
          <div><div className="tracking-[0.28em] text-white font-semibold">OBSIDIAN NEXUS</div><div className="text-[11px] text-graphite-300">Cyber intelligence and security operations</div></div>
        </div>
        <div className="space-y-3">
          {!challenge ? (
            <>
              <Field label="Username"><input className="input" autoFocus autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} /></Field>
              <Field label="Password"><input className="input" type="password" autoComplete="current-password" value={p} onChange={(e) => setP(e.target.value)} /></Field>
            </>
          ) : (
            <Field label="Authenticator code (TOTP)"><input className="input mono tracking-[0.4em]" autoFocus inputMode="numeric" maxLength={8} value={code} onChange={(e) => setCode(e.target.value)} /></Field>
          )}
          <ErrorBox error={err} />
          <Busy busy={busy} className="btn-primary w-full py-2"><Lock size={14} />{challenge ? 'Verify' : 'Sign in'}</Busy>
          {sso?.enabled && !challenge && (
            <a className="btn-ghost w-full py-2 justify-center" href={`/api/auth/oidc/login?next=${encodeURIComponent(loc.state?.from || '/')}`}>
              <KeyRound size={14} />Sign in with {sso.label}
            </a>
          )}
          {samlSso?.enabled && !challenge && (
            <a className="btn-ghost w-full py-2 justify-center" href={`/api/auth/saml/login?next=${encodeURIComponent(loc.state?.from || '/')}`}>
              <KeyRound size={14} />Sign in with {samlSso.label}
            </a>
          )}
        </div>
        <p className="text-[11px] text-graphite-400 mt-5">Access is logged and audited. Failed attempts lock the account for 15 minutes after 5 tries.</p>
      </form>
    </div>
  )
}
