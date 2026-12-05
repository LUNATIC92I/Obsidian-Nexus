import { Play } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { splitList } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'
import { Badge, Busy, ErrorBox, Field, Json, Note } from './ui'

/** Request a tool execution through the gateway. The backend enforces scope, ROE, impact and approval; this form only collects parameters. */
export function ToolRunForm({ tool: initialTool, target: initialTarget, engagementId, onSubmitted }: { tool?: string; target?: string; engagementId?: number; onSubmitted?: (r: any) => void }) {
  const reg = useApi<any>('/tools')
  const eng = useApi<any[]>(engagementId ? null : '/engagements')
  const [tool, setTool] = useState(initialTool || 'nmap')
  const [eid, setEid] = useState<string>(engagementId ? String(engagementId) : '')
  const [vals, setVals] = useState<Record<string, any>>({ target: initialTarget || '' })
  useEffect(() => { setVals({ target: initialTarget || '' }) }, [tool, initialTarget])
  const def = reg.data?.tools.find((t: any) => t.key === tool)
  const a = useAction(() => {
    const params: Record<string, unknown> = {}
    def.params.forEach((p: any) => {
      const v = vals[p.name]
      if (v === undefined || v === '' || v === null) return
      params[p.name] = p.kind === 'int' ? Number(v) : p.kind === 'bool' ? !!v : p.kind === 'tags' ? splitList(String(v)) : v
    })
    return api.post('/tools/execute', { tool, params, engagement_id: Number(eid) })
  })
  const res = a.result as any
  return (
    <div className="space-y-3">
      <ErrorBox error={reg.error} />
      <div className="grid grid-cols-2 gap-3">
        <Field label="Tool"><select className="input" value={tool} onChange={(e) => setTool(e.target.value)}>{reg.data?.tools.map((t: any) => <option key={t.key} value={t.key}>{t.name} ({t.impact})</option>)}</select></Field>
        {!engagementId && <Field label="Engagement"><select className="input" value={eid} onChange={(e) => setEid(e.target.value)}><option value="">select an authorised engagement</option>{eng.data?.map((x) => <option key={x.id} value={x.id}>{x.name} ({x.status})</option>)}</select></Field>}
      </div>
      {def && <p className="text-[12px] text-graphite-300">{def.description} <Badge tone={def.impact === 'low' ? 'grey' : 'orange'}>impact {def.impact}</Badge></p>}
      <div className="grid grid-cols-2 gap-3">
        {def?.params.map((p: any) => (
          <Field key={p.name} label={`${p.name}${p.required ? ' *' : ''}`}>
            {p.kind === 'enum' ? <select className="input" value={vals[p.name] ?? p.default ?? ''} onChange={(e) => setVals({ ...vals, [p.name]: e.target.value })}>{p.choices.map((c: string) => <option key={c}>{c}</option>)}</select>
              : p.kind === 'bool' ? <input type="checkbox" checked={!!vals[p.name]} onChange={(e) => setVals({ ...vals, [p.name]: e.target.checked })} />
                : p.kind === 'text' ? <textarea className="input" rows={3} placeholder={p.help || ''} value={vals[p.name] ?? ''} onChange={(e) => setVals({ ...vals, [p.name]: e.target.value })} />
                : <input className={`input ${p.kind === 'target' ? 'mono' : ''}`} placeholder={p.help || (p.default != null ? String(p.default) : '')} value={vals[p.name] ?? ''} onChange={(e) => setVals({ ...vals, [p.name]: e.target.value })} />}
          </Field>
        ))}
      </div>
      <Note>The gateway checks: engagement active and approved, target inside scope and not excluded, time window, tool allowed, impact within the engagement maximum, kill switch. Medium and higher impact requires approval by another user.</Note>
      <ErrorBox error={a.error} />
      <Busy busy={a.busy} disabled={!eid || !vals.target} className="btn-primary" onClick={async () => { const r = await a.run(); if (r) onSubmitted?.(r) }}><Play size={14} />Request execution</Busy>
      {res && <Json value={{ id: res.id, status: res.status, block_reason: res.block_reason, approval_id: res.approval_id, argv: res.argv }} />}
    </div>
  )
}
