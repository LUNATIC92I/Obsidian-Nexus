import { X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { live, type LiveMsg } from '../lib/live'
import { ago } from '../lib/format'

const describe = (m: LiveMsg) => {
  const d = m.data || {}
  switch (m.topic) {
    case 'alerts': return `${d.created ?? ''} alert(s) raised by ${d.source ?? 'detection'}`
    case 'intel': return d.sightings !== undefined ? `${d.sightings} IOC sighting(s), ${d.alerts} alert(s)` : `IOCs ${d.created ?? 0} new, ${d.updated ?? 0} updated (${d.source ?? ''})`
    case 'events': return `${d.ingested} event(s) ingested`
    case 'agents': return d.step ? `${d.agent} · ${d.step}: ${d.message ?? ''}` : `agent ${d.agent} run #${d.run_id} ${d.status}`
    case 'approvals': return d.summary ? `approval #${d.id} requested: ${d.summary}` : `approval #${d.id} ${d.status}`
    case 'tools': return `tool execution #${d.id} ${d.tool ?? ''} ${d.status}${d.reason ? ': ' + d.reason : ''}`
    case 'missions': return `mission #${d.id} ${d.status}`
    case 'workflows': return `workflow run #${d.run_id} ${d.status}`
    case 'jobs': return `job ${String(d.id).slice(0, 8)} ${d.kind} ${d.status}`
    case 'system': return d.connected ? `stream connected as ${d.user}` : d.kill_switch !== undefined ? `kill switch ${d.kill_switch ? 'ENGAGED' : 'released'}` : JSON.stringify(d)
    case 'notifications': return `notification: ${d.message}`
    default: return JSON.stringify(d).slice(0, 160)
  }
}

export function LiveFeed({ onClose }: { onClose: () => void }) {
  const [, tick] = useState(0)
  useEffect(() => live.subscribe(() => tick((n) => n + 1)), [])
  const items = live.feed()
  return (
    <aside className="w-80 shrink-0 border-l border-graphite-800 bg-ink flex flex-col">
      <div className="panel-head"><span className="panel-title">Live platform events</span><button onClick={onClose} className="text-graphite-300 hover:text-white"><X size={15} /></button></div>
      <div className="flex-1 overflow-y-auto">
        {items.length === 0 && <div className="text-graphite-400 p-4 text-[12px]">Events published by the platform (jobs, alerts, agents, approvals) appear here as they happen.</div>}
        {items.map((m, i) => (
          <div key={i} className="px-4 py-2 border-b border-graphite-800 text-[12px]">
            <div className="flex justify-between text-[10.5px] text-graphite-400"><span className="uppercase tracking-wider text-cyan-400">{m.topic}</span><span>{ago(m.ts)}</span></div>
            <div className="text-graphite-200 mt-0.5 break-words">{describe(m)}</div>
          </div>
        ))}
      </div>
    </aside>
  )
}
