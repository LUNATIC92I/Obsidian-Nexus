// Thin API client. Access token in memory + sessionStorage, refresh token rotated on 401.
export class ApiError extends Error {
  status: number
  detail: unknown
  constructor(status: number, detail: unknown) {
    super(typeof detail === 'string' ? detail : status === 0 ? 'Network error' : `HTTP ${status}`)
    this.status = status
    this.detail = detail
  }
}

const KEY = 'onx.session'
type Tokens = { access: string; refresh: string }
let tokens: Tokens | null = (() => {
  try { return JSON.parse(sessionStorage.getItem(KEY) || 'null') } catch { return null }
})()
const listeners = new Set<() => void>()

export const session = {
  get: () => tokens,
  set(t: Tokens | null) {
    tokens = t
    if (t) sessionStorage.setItem(KEY, JSON.stringify(t)); else sessionStorage.removeItem(KEY)
    listeners.forEach((l) => l())
  },
  subscribe(l: () => void) { listeners.add(l); return () => { listeners.delete(l) } },
}

let refreshing: Promise<boolean> | null = null
async function refresh(): Promise<boolean> {
  if (!tokens?.refresh) return false
  refreshing ??= (async () => {
    try {
      const r = await fetch('/api/auth/refresh', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refresh_token: tokens!.refresh }),
      })
      if (!r.ok) { session.set(null); return false }
      const d = await r.json()
      session.set({ access: d.access_token, refresh: d.refresh_token })
      return true
    } catch { return false } finally { setTimeout(() => { refreshing = null }, 0) }
  })()
  return refreshing
}

function errDetail(d: unknown): string {
  if (!d || typeof d !== 'object') return String(d ?? '')
  const det = (d as { detail?: unknown }).detail
  if (typeof det === 'string') return det
  if (Array.isArray(det)) return det.map((e: { loc?: unknown[]; msg?: string }) => `${(e.loc || []).slice(1).join('.')}: ${e.msg}`).join('; ')
  if (det && typeof det === 'object') return JSON.stringify(det)
  return JSON.stringify(d)
}

export async function request<T = unknown>(method: string, path: string, body?: unknown, opts: { raw?: boolean; retry?: boolean } = {}): Promise<T> {
  const headers: Record<string, string> = {}
  if (tokens?.access) headers.authorization = `Bearer ${tokens.access}`
  let payload: BodyInit | undefined
  if (body instanceof FormData) payload = body
  else if (body !== undefined) { headers['content-type'] = 'application/json'; payload = JSON.stringify(body) }
  let r: Response
  try {
    r = await fetch(`/api${path}`, { method, headers, body: payload })
  } catch {
    throw new ApiError(0, 'Network error: the API is unreachable')
  }
  if (r.status === 401 && opts.retry !== false && tokens?.refresh && !path.startsWith('/auth/login')) {
    if (await refresh()) return request<T>(method, path, body, { ...opts, retry: false })
  }
  if (!r.ok) {
    let d: unknown = null
    try { d = await r.json() } catch { /* not json */ }
    throw new ApiError(r.status, errDetail(d) || r.statusText)
  }
  if (opts.raw) return r as unknown as T
  if (r.status === 204) return undefined as T
  const ct = r.headers.get('content-type') || ''
  return (ct.includes('json') ? r.json() : r.text()) as Promise<T>
}

export const api = {
  get: <T = any>(p: string) => request<T>('GET', p),
  post: <T = any>(p: string, b?: unknown) => request<T>('POST', p, b ?? {}),
  put: <T = any>(p: string, b?: unknown) => request<T>('PUT', p, b ?? {}),
  patch: <T = any>(p: string, b?: unknown) => request<T>('PATCH', p, b ?? {}),
  del: <T = any>(p: string) => request<T>('DELETE', p),
  upload: <T = any>(p: string, form: FormData) => request<T>('POST', p, form),
  async download(p: string, filename: string, method = 'GET', body?: unknown) {
    const r = await request<Response>(method, p, body, { raw: true })
    const blob = await r.blob()
    const cd = r.headers.get('content-disposition') || ''
    const m = /filename="?([^";]+)"?/.exec(cd)
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = m?.[1] || filename
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 2000)
  },
}

export function qs(params: Record<string, unknown>): string {
  const u = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== '') u.set(k, String(v)) })
  const s = u.toString()
  return s ? `?${s}` : ''
}
