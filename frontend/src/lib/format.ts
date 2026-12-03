export const fmtDate = (s?: string | null) => {
  if (!s) return ''
  const d = new Date(s.endsWith('Z') || /[+-]\d\d:\d\d$/.test(s) ? s : s + 'Z')
  return isNaN(+d) ? s : d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}
export const ago = (s?: string | null) => {
  if (!s) return ''
  const d = new Date(s.endsWith('Z') || /[+-]\d\d:\d\d$/.test(s) ? s : s + 'Z')
  const sec = Math.round((Date.now() - +d) / 1000)
  if (sec < 60) return `${Math.max(sec, 0)}s ago`
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`
  if (sec < 86400) return `${Math.round(sec / 3600)}h ago`
  return `${Math.round(sec / 86400)}d ago`
}
export const num = (n?: number | null, d = 0) => (n === null || n === undefined ? 'n/a' : n.toLocaleString(undefined, { maximumFractionDigits: d }))
export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const
export const sevColor: Record<string, string> = { critical: '#ff3b5c', high: '#ff7a1a', medium: '#f5c542', low: '#22d3ee', info: '#5b6676' }
export const splitList = (s: string) => s.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean)
