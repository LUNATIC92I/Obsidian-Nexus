import { useEffect, useRef, useSyncExternalStore } from 'react'
import { session } from './api'

export type LiveMsg = { topic: string; ts?: string; data: any }
type Sub = (m: LiveMsg) => void

const subs = new Set<Sub>()
const feed: LiveMsg[] = []
let ws: WebSocket | null = null
let state: 'offline' | 'connecting' | 'live' = 'offline'
let retry = 0
const stateSubs = new Set<() => void>()
const setState = (s: typeof state) => { state = s; stateSubs.forEach((f) => f()) }

function connect() {
  const t = session.get()
  if (!t || ws) return
  setState('connecting')
  const proto = location.protocol === 'https:' ? 'wss' : 'ws'
  const sock = new WebSocket(`${proto}://${location.host}/api/ws`)
  ws = sock
  sock.onopen = () => sock.send(JSON.stringify({ token: session.get()?.access }))
  sock.onmessage = (ev) => {
    try {
      const m = JSON.parse(ev.data) as LiveMsg
      if (m.topic === 'system' && m.data?.connected) { setState('live'); retry = 0 }
      feed.unshift({ ...m, ts: m.ts ?? new Date().toISOString() })
      if (feed.length > 200) feed.length = 200
      subs.forEach((s) => s(m))
    } catch { /* ignore */ }
  }
  sock.onclose = (ev) => {
    ws = null
    setState('offline')
    // 4403: password change required; the console reconnects through live.start() once it is done
    if (session.get() && ev.code !== 4403) setTimeout(connect, Math.min(30000, 1000 * 2 ** retry++))
  }
}

session.subscribe(() => { if (!session.get()) ws?.close(); else connect() })

export const live = {
  start: connect,
  feed: () => feed,
  subscribe(s: Sub) { subs.add(s); return () => { subs.delete(s) } },
}

export function useLiveState() {
  return useSyncExternalStore((f) => { stateSubs.add(f); return () => { stateSubs.delete(f) } }, () => state)
}

/** Call `cb` (debounced) when a message on one of `topics` arrives. */
export function useLive(topics: string[], cb: () => void) {
  const ref = useRef(cb)
  ref.current = cb
  const key = topics.join(',')
  useEffect(() => {
    if (!key) return
    const set = new Set(key.split(','))
    let t: ReturnType<typeof setTimeout> | null = null
    return live.subscribe((m) => {
      if (!set.has(m.topic)) return
      if (t) clearTimeout(t)
      t = setTimeout(() => ref.current(), 400)
    })
  }, [key])
}
