import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { api, session } from './api'
import { live } from './live'

export type Me = { id: number; username: string; email: string; full_name: string; role: string; mfa_enabled: boolean; permissions: string[]; must_change_password?: boolean; auth_source?: 'local' | 'oidc' | 'saml'
  tenant?: { id: number; slug: string; name: string; platform: boolean } }
type Ctx = { me: Me | null; loading: boolean; can: (perm: string) => boolean; reload: () => Promise<void>; logout: () => Promise<void> }
const AuthCtx = createContext<Ctx>(null as unknown as Ctx)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null)
  const [loading, setLoading] = useState(true)
  const reload = useCallback(async () => {
    if (!session.get()) { setMe(null); setLoading(false); return }
    try { const m = await api.get<Me>('/auth/me'); setMe(m); if (!m.must_change_password) live.start() } catch { setMe(null); session.set(null) } finally { setLoading(false) }
  }, [])
  useEffect(() => { reload() }, [reload])
  useEffect(() => session.subscribe(() => { if (!session.get()) setMe(null) }), [])
  const can = useCallback((perm: string) => {
    if (!me) return false
    const [mod] = perm.split(':')
    return me.permissions.includes(perm) || me.permissions.includes(`${mod}:admin`)
  }, [me])
  const logout = useCallback(async () => {
    try { await api.post('/auth/logout') } catch { /* ignore */ }
    session.set(null); setMe(null)
  }, [])
  return <AuthCtx.Provider value={{ me, loading, can, reload, logout }}>{children}</AuthCtx.Provider>
}

export const useAuth = () => useContext(AuthCtx)
