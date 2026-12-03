import clsx from 'clsx'
import { AnimatePresence, motion } from 'framer-motion'
import { AlertTriangle, Loader2, X } from 'lucide-react'
import { Fragment, useState, type ReactNode } from 'react'
import { sevColor } from '../lib/format'

export function Panel({ title, actions, children, className, bodyClass }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClass?: string }) {
  return (
    <section className={clsx('panel flex flex-col min-w-0', className)}>
      {(title || actions) && <div className="panel-head"><h3 className="panel-title">{title}</h3><div className="flex items-center gap-2">{actions}</div></div>}
      <div className={clsx('min-w-0', bodyClass ?? 'p-4')}>{children}</div>
    </section>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="text-graphite-300 mt-1 max-w-3xl">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function Stat({ label, value, hint, tone = 'blue', icon }: { label: string; value: ReactNode; hint?: ReactNode; tone?: 'blue' | 'cyan' | 'orange' | 'red' | 'green' | 'grey'; icon?: ReactNode }) {
  const c = { blue: 'text-volt-300', cyan: 'text-cyan-300', orange: 'text-flare-400', red: 'text-crit', green: 'text-ok', grey: 'text-graphite-200' }[tone]
  return (
    <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} className="panel px-4 py-3">
      <div className="flex items-center justify-between text-[10.5px] uppercase tracking-[0.14em] text-graphite-300">{label}<span className="text-graphite-400">{icon}</span></div>
      <div className={clsx('text-2xl font-semibold mt-1 tabular-nums', c)}>{value}</div>
      {hint && <div className="text-[11.5px] text-graphite-400 mt-0.5">{hint}</div>}
    </motion.div>
  )
}

export function Sev({ s }: { s?: string | null }) {
  const v = (s || 'info').toLowerCase()
  const col = sevColor[v] ?? '#5b6676'
  return <span className="chip uppercase tracking-wide" style={{ color: col, borderColor: col + '66', background: col + '14' }}>{v}</span>
}

const toneMap: Record<string, string> = {
  blue: 'text-volt-300 border-volt-500/40 bg-volt-500/10', cyan: 'text-cyan-300 border-cyan-400/40 bg-cyan-400/10',
  orange: 'text-flare-400 border-flare-500/40 bg-flare-500/10', red: 'text-crit border-crit/40 bg-crit/10',
  green: 'text-ok border-ok/40 bg-ok/10', grey: 'text-graphite-200 border-graphite-500 bg-graphite-800',
}
export function Badge({ children, tone = 'grey', title }: { children: ReactNode; tone?: keyof typeof toneMap | string; title?: string }) {
  return <span title={title} className={clsx('chip', toneMap[tone] ?? toneMap.grey)}>{children}</span>
}

const statusTone: Record<string, string> = {
  new: 'orange', open: 'orange', triage: 'orange', pending: 'orange', queued: 'grey', running: 'cyan', in_progress: 'cyan', investigating: 'cyan',
  contained: 'blue', eradicated: 'blue', recovered: 'blue', resolved: 'green', closed: 'green', completed: 'green', succeeded: 'green', success: 'green',
  approved: 'green', active: 'cyan', production: 'green', failed: 'red', error: 'red', blocked: 'red', rejected: 'red', cancelled: 'grey', killed: 'red',
  false_positive: 'grey', expired: 'grey', draft: 'grey', test: 'blue', awaiting_approval: 'orange', paused: 'grey', implemented: 'green', partial: 'blue',
  ingest_only: 'cyan', planned: 'grey', confirmed: 'red', to_verify: 'orange', remediated: 'green', accepted: 'grey', acknowledged: 'blue', ok: 'green', not_configured: 'grey',
  revoked: 'grey', denied: 'red', done: 'green', todo: 'grey', skipped: 'grey', not_applicable: 'grey', in_remediation: 'cyan', triaged: 'blue', escalated: 'orange', failure: 'red', fact: 'green', hypothesis: 'orange',
}
export function Status({ s }: { s?: string | null }) {
  if (!s) return null
  return <Badge tone={statusTone[s] ?? 'grey'}>{s.replace(/_/g, ' ')}</Badge>
}

export function Demo({ on }: { on?: boolean }) {
  if (!on) return null
  return <span title="Demonstration data, not real activity" className="chip border-flare-500/50 text-flare-400 bg-flare-500/10 font-mono">DEMO</span>
}

export function Loading({ label = 'Loading' }: { label?: string }) {
  return <div className="flex items-center gap-2 text-graphite-300 py-6 justify-center"><Loader2 className="animate-spin" size={16} />{label}</div>
}
export function ErrorBox({ error }: { error?: string | null }) {
  if (!error) return null
  return <div className="flex items-start gap-2 rounded-md border border-crit/40 bg-crit/10 text-[#ffb3c0] px-3 py-2 text-[12.5px]"><AlertTriangle size={15} className="mt-0.5 shrink-0" /><span className="break-words min-w-0">{error}</span></div>
}
export function Note({ children, tone = 'blue' }: { children: ReactNode; tone?: 'blue' | 'orange' }) {
  return <div className={clsx('rounded-md border px-3 py-2 text-[12.5px]', tone === 'blue' ? 'border-volt-500/30 bg-volt-500/5 text-graphite-200' : 'border-flare-500/40 bg-flare-500/10 text-flare-400')}>{children}</div>
}
export function Empty({ children = 'No data yet.' }: { children?: ReactNode }) {
  return <div className="text-graphite-400 text-center py-8 text-[12.5px]">{children}</div>
}

export function Field({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return <label className={clsx('block', className)}><span className="label">{label}</span>{children}</label>
}

export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <AnimatePresence>
      {open && (
        <motion.div className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 p-6 overflow-y-auto" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onMouseDown={onClose}>
          <motion.div initial={{ y: 12, opacity: 0 }} animate={{ y: 0, opacity: 1 }} exit={{ y: 12, opacity: 0 }} onMouseDown={(e) => e.stopPropagation()}
            className={clsx('panel w-full mt-10 shadow-2xl shadow-black', wide ? 'max-w-5xl' : 'max-w-xl')}>
            <div className="panel-head"><h3 className="text-sm font-semibold text-white">{title}</h3><button onClick={onClose} className="text-graphite-300 hover:text-white"><X size={16} /></button></div>
            <div className="p-4">{children}</div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { key: T; label: ReactNode }[]; value: T; onChange: (t: T) => void }) {
  return (
    <div className="flex gap-1 border-b border-graphite-700 mb-4 overflow-x-auto">
      {tabs.map((t) => (
        <button key={t.key} onClick={() => onChange(t.key)} className={clsx('px-3 py-2 text-[12.5px] border-b-2 -mb-px transition whitespace-nowrap', value === t.key ? 'border-cyan-400 text-white' : 'border-transparent text-graphite-300 hover:text-graphite-100')}>{t.label}</button>
      ))}
    </div>
  )
}

export function Json({ value, className }: { value: unknown; className?: string }) {
  return <pre className={clsx('mono bg-ink border border-graphite-700 rounded-md p-3 overflow-auto max-h-96 text-graphite-200 whitespace-pre-wrap break-all', className)}>{typeof value === 'string' ? value : JSON.stringify(value, null, 2)}</pre>
}

export function Busy({ busy, children, ...p }: React.ButtonHTMLAttributes<HTMLButtonElement> & { busy?: boolean }) {
  return <button {...p} disabled={busy || p.disabled}>{busy ? <Loader2 size={14} className="animate-spin" /> : null}{children}</button>
}

export function Confirm({ text, onConfirm, children, className = 'btn-ghost' }: { text: string; onConfirm: () => void; children: ReactNode; className?: string }) {
  const [o, setO] = useState(false)
  return (
    <>
      <button className={className} onClick={() => setO(true)}>{children}</button>
      <Modal open={o} onClose={() => setO(false)} title="Confirm">
        <p className="text-graphite-200 mb-4">{text}</p>
        <div className="flex justify-end gap-2"><button className="btn-ghost" onClick={() => setO(false)}>Cancel</button><button className="btn-warn" onClick={() => { setO(false); onConfirm() }}>Confirm</button></div>
      </Modal>
    </>
  )
}

export function Mitre({ ids }: { ids?: string[] }) {
  if (!ids?.length) return null
  return <span className="inline-flex flex-wrap gap-1">{ids.map((t) => (
    <a key={t} href={`https://attack.mitre.org/techniques/${t.replace('.', '/')}/`} target="_blank" rel="noreferrer" className="chip border-volt-500/40 text-volt-300 hover:bg-volt-500/10 font-mono">{t}</a>
  ))}</span>
}

export function KV({ items }: { items: [string, ReactNode][] }) {
  return <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-[12.5px]">{items.map(([k, v]) => (
    <Fragment key={k}><dt className="text-graphite-400">{k}</dt><dd className="text-graphite-100 break-words min-w-0">{v ?? ''}</dd></Fragment>
  ))}</dl>
}

export function ScoreBar({ v, max = 100 }: { v: number; max?: number }) {
  const p = Math.max(0, Math.min(100, (v / max) * 100))
  const col = p >= 80 ? '#ff3b5c' : p >= 60 ? '#ff7a1a' : p >= 35 ? '#f5c542' : '#22d3ee'
  return <div className="flex items-center gap-2 min-w-[90px]"><div className="h-1.5 flex-1 rounded bg-graphite-700 overflow-hidden"><div className="h-full rounded" style={{ width: `${p}%`, background: col }} /></div><span className="tabular-nums text-[11.5px] w-8 text-right">{Math.round(v)}</span></div>
}
