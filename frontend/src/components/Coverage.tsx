import { useApi } from '../lib/hooks'
import { ErrorBox, Loading } from './ui'

/** ATT&CK coverage matrix: techniques covered by production rules and by hunting analytics. */
export function CoverageMatrix() {
  const q = useApi<any>('/mitre/coverage')
  if (q.error) return <ErrorBox error={q.error} />
  if (!q.data) return <Loading />
  const { tactics, rules, analytics, names } = q.data
  return (
    <div>
      <div className="flex gap-4 text-[11.5px] text-graphite-300 mb-2">
        <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-sm bg-ok/30 border border-ok/60" />rule + analytic</span>
        <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-sm bg-volt-500/25 border border-volt-500/60" />production rule</span>
        <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-sm bg-cyan-400/15 border border-cyan-400/50" />hunting analytic</span>
      </div>
      <div className="overflow-x-auto">
        <div className="grid gap-2" style={{ gridTemplateColumns: `repeat(${tactics.length}, minmax(130px, 1fr))` }}>
          {tactics.map((t: string) => {
            const ids = Array.from(new Set([...(rules[t] || []), ...(analytics[t] || [])])).sort()
            return (
              <div key={t}>
                <div className="text-[10px] uppercase tracking-wider text-graphite-300 mb-1 h-8">{t.replace(/-/g, ' ')} <span className="text-graphite-500">({ids.length})</span></div>
                <div className="space-y-1">{ids.map((id) => {
                  const r = (rules[t] || []).includes(id), a = (analytics[t] || []).includes(id)
                  const cls = r && a ? 'bg-ok/20 border-ok/50' : r ? 'bg-volt-500/20 border-volt-500/50' : 'bg-cyan-400/10 border-cyan-400/40'
                  return <a key={id} href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`} target="_blank" rel="noreferrer" className={`block rounded border px-1.5 py-1 text-[10.5px] leading-tight ${cls}`} title={names?.[id]}><span className="mono">{id}</span><div className="text-graphite-300 truncate">{names?.[id]}</div></a>
                })}</div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
