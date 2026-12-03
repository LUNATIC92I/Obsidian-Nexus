import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api'
import { useLive } from './live'

export function useApi<T = any>(path: string | null, opts: { refreshOn?: string[]; interval?: number } = {}) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(!!path)
  const seq = useRef(0)
  const load = useCallback(async () => {
    if (!path) return
    const n = ++seq.current
    setLoading(true)
    try {
      const d = await api.get<T>(path)
      if (n === seq.current) { setData(d); setError(null) }
    } catch (e) {
      if (n === seq.current) setError((e as Error).message)
    } finally {
      if (n === seq.current) setLoading(false)
    }
  }, [path])
  useEffect(() => { load() }, [load])
  useEffect(() => {
    if (!opts.interval) return
    const t = setInterval(load, opts.interval)
    return () => clearInterval(t)
  }, [load, opts.interval])
  useLive(opts.refreshOn ?? [], load)
  return { data, error, loading, reload: load, setData }
}

/** Wraps an async action with busy/error/result state. */
export function useAction<A extends unknown[], R>(fn: (...a: A) => Promise<R>) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<R | null>(null)
  const run = useCallback(async (...a: A): Promise<R | undefined> => {
    setBusy(true); setError(null)
    try { const r = await fn(...a); setResult(r); return r } catch (e) { setError((e as Error).message); return undefined } finally { setBusy(false) }
  }, [fn])
  return { run, busy, error, result, setError, setResult }
}
