import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

class FakeSocket {
  static all: FakeSocket[] = []
  sent: string[] = []
  onopen?: () => void
  onmessage?: (ev: { data: string }) => void
  onclose?: (ev: { code: number }) => void
  constructor(public url: string) { FakeSocket.all.push(this) }
  send(d: string) { this.sent.push(d) }
  close() { this.onclose?.({ code: 1000 }) }
}

async function load() {
  vi.resetModules()
  sessionStorage.setItem('onx.session', JSON.stringify({ access: 'A', refresh: 'R' }))
  return import('../lib/live')
}

describe('live channel', () => {
  beforeEach(() => { FakeSocket.all = []; vi.useFakeTimers(); vi.stubGlobal('WebSocket', FakeSocket) })
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); sessionStorage.clear() })

  it('authenticates with the access token and delivers messages', async () => {
    const { live } = await load()
    const got: string[] = []
    live.subscribe((m) => got.push(m.topic))
    live.start()
    const s = FakeSocket.all[0]
    s.onopen?.()
    expect(JSON.parse(s.sent[0])).toEqual({ token: 'A' })
    s.onmessage?.({ data: JSON.stringify({ topic: 'alerts', data: { id: 1 } }) })
    s.onmessage?.({ data: 'not json' })
    expect(got).toEqual(['alerts'])
    expect(live.feed()[0].topic).toBe('alerts')
  })

  it('reconnects with backoff after an ordinary close', async () => {
    const { live } = await load()
    live.start()
    FakeSocket.all[0].onclose?.({ code: 1006 })
    expect(FakeSocket.all).toHaveLength(1)
    vi.advanceTimersByTime(1000)
    expect(FakeSocket.all).toHaveLength(2)
  })

  it('does not reconnect while a password change is required (4403)', async () => {
    const { live } = await load()
    live.start()
    FakeSocket.all[0].onclose?.({ code: 4403 })
    vi.advanceTimersByTime(60000)
    expect(FakeSocket.all).toHaveLength(1)
  })
})
