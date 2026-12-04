import { useEffect, useState } from 'react'
import { Navigate } from 'react-router-dom'
import { ErrorBox, Loading } from '../components/ui'
import { session } from '../lib/api'
import { useAuth } from '../lib/auth'

/** End of single sign-on: the API redirects here with the session tokens in the URL fragment. */
export default function LoginSso() {
  const { reload } = useAuth()
  const [target, setTarget] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    const p = new URLSearchParams(window.location.hash.slice(1))
    // remove the tokens from the address bar and the history entry
    window.history.replaceState(null, '', window.location.pathname)
    const access = p.get('access_token')
    const refresh = p.get('refresh_token')
    if (!access || !refresh) { setErr('The sign-in response is incomplete. Start again from the sign-in page.'); return }
    session.set({ access, refresh })
    const next = p.get('next') || '/'
    reload().then(() => setTarget(next.startsWith('/') && !next.startsWith('//') ? next : '/'))
  }, [reload])
  if (target) return <Navigate to={target} replace />
  return <div className="h-full flex items-center justify-center">{err ? <div className="w-[380px]"><ErrorBox error={err} /><a className="btn-ghost mt-3" href="/login">Sign in</a></div> : <Loading label="Signing in" />}</div>
}
