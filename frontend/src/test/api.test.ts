import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

// the module keeps its tokens in memory: load a fresh copy for each test
async function load(tokens: { access: string; refresh: string } | null) {
  vi.resetModules()
  sessionStorage.clear()
  if (tokens) sessionStorage.setItem('onx.session', JSON.stringify(tokens))
  return import('../lib/api')
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

describe('api client', () => {
  let fetchMock: ReturnType<typeof vi.fn>
  beforeEach(() => { fetchMock = vi.fn(); vi.stubGlobal('fetch', fetchMock) })
  afterEach(() => { vi.unstubAllGlobals() })

  it('sends the access token', async () => {
    const { api } = await load({ access: 'A1', refresh: 'R1' })
    fetchMock.mockResolvedValueOnce(json(200, { ok: true }))
    expect(await api.get('/x')).toEqual({ ok: true })
    expect(fetchMock.mock.calls[0][1].headers.authorization).toBe('Bearer A1')
  })

  it('refreshes once on 401 and retries with the new token', async () => {
    const { api, session } = await load({ access: 'old', refresh: 'R1' })
    fetchMock.mockImplementation(async (url: string, init: RequestInit) => {
      if (url === '/api/auth/refresh') return json(200, { access_token: 'new', refresh_token: 'R2' })
      const auth = (init.headers as Record<string, string>).authorization
      return auth === 'Bearer new' ? json(200, { ok: true }) : json(401, { detail: 'expired' })
    })
    // two requests fail at the same time: a single refresh serves both
    const [a, b] = await Promise.all([api.get('/a'), api.get('/b')])
    expect(a).toEqual({ ok: true })
    expect(b).toEqual({ ok: true })
    expect(fetchMock.mock.calls.filter(([u]) => u === '/api/auth/refresh')).toHaveLength(1)
    expect(session.get()).toEqual({ access: 'new', refresh: 'R2' })
  })

  it('signs out when the refresh is refused', async () => {
    const { api, session, ApiError } = await load({ access: 'old', refresh: 'revoked' })
    fetchMock.mockImplementation(async (url: string) =>
      url === '/api/auth/refresh' ? json(401, { detail: 'revoked' }) : json(401, { detail: 'expired' }))
    const err = await api.get('/a').catch((e) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err.status).toBe(401)
    expect(session.get()).toBeNull()
    expect(sessionStorage.getItem('onx.session')).toBeNull()
  })

  it('does not try to refresh a failed login', async () => {
    const { api } = await load({ access: 'old', refresh: 'R1' })
    fetchMock.mockResolvedValue(json(401, { detail: 'invalid credentials' }))
    await expect(api.post('/auth/login', {})).rejects.toThrow('invalid credentials')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('formats validation errors', async () => {
    const { api } = await load(null)
    fetchMock.mockResolvedValue(json(422, { detail: [{ loc: ['body', 'username'], msg: 'too short' }, { loc: ['body', 'role'], msg: 'unknown' }] }))
    await expect(api.post('/users', {})).rejects.toThrow('username: too short; role: unknown')
  })

  it('reports an unreachable API as a network error', async () => {
    const { api, ApiError } = await load(null)
    fetchMock.mockRejectedValue(new TypeError('failed'))
    const err = await api.get('/health').catch((e) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err.status).toBe(0)
  })

  it('builds query strings without empty values', async () => {
    const { qs } = await load(null)
    expect(qs({ a: 1, b: '', c: null, d: undefined, e: 'x y' })).toBe('?a=1&e=x+y')
    expect(qs({})).toBe('')
  })
})
