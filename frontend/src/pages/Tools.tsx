import { ExternalLink, Square } from 'lucide-react'
import { useState } from 'react'
import { ToolRunForm } from '../components/ToolRun'
import { Badge, Empty, ErrorBox, Json, KV, Modal, Note, PageHeader, Panel, Status, Tabs } from '../components/ui'
import { api, qs } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useApi } from '../lib/hooks'

export default function Tools() {
  const { can } = useAuth()
  const [tab, setTab] = useState<'registry' | 'run' | 'history'>('registry')
  const reg = useApi<any>('/tools')
  return (
    <div>
      <PageHeader title="Tool Registry" subtitle="Security tools the platform can run, HexStrike-style, through a single gateway: fixed argv templates (no shell), validated parameters, scope and ROE checks, sandboxed containers and full command logging." />
      {reg.data && <div className="mb-4"><Note tone={reg.data.sandbox.mode === 'disabled' ? 'orange' : 'blue'}>
        Sandbox mode: <b>{reg.data.sandbox.mode}</b>{reg.data.sandbox.mode === 'docker' ? ' (containers with all capabilities dropped, read-only root, memory, CPU and PID limits)' : ''}{reg.data.sandbox.mode === 'kubernetes' ? ' (one Kubernetes Job per run: all capabilities dropped, read-only root, CPU and memory limits, network policies per tool type)' : ''}.
        {reg.data.sandbox.mode === 'disabled' && ' Executions are validated and recorded but not run. Set ONX_SANDBOX=docker on a host with Docker to run tools.'}
        {reg.data.sandbox.mode === 'docker' && <>{' '}Docker CLI on API host: {reg.data.sandbox.docker_cli ? 'available' : 'not found'}.</>}
      </Note></div>}
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'registry', label: 'Registry' }, ...(can('tools:execute') ? [{ key: 'run' as const, label: 'Request execution' }] : []), { key: 'history', label: 'Command log' }]} />
      <ErrorBox error={reg.error} />
      {tab === 'registry' && (
        <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-3">{reg.data?.tools.map((t: any) => (
          <div key={t.key} className="panel p-4">
            <div className="flex justify-between items-start"><div><div className="text-white font-medium">{t.name}</div><div className="text-[11.5px] text-graphite-400">{t.category} · binary {t.binary}</div></div><Badge tone={t.impact === 'low' ? 'grey' : 'orange'}>impact {t.impact}</Badge></div>
            <p className="text-[12.5px] text-graphite-300 mt-2">{t.description}</p>
            <div className="mt-2 text-[11.5px] text-graphite-400">{t.executor === 'pentagi' ? 'runs as a PentAGI flow' : <>image <span className="mono">{t.image}</span> · parser {t.parser || 'none'}</>}</div>
            <div className="mt-1 text-[11.5px] text-graphite-400">runs on <b className="text-graphite-200">{t.runs_on}</b>{!t.ready && <span className="text-flare-400"> · not available: {t.executor === 'pentagi' ? 'configure and enable the PentAGI connector' : 'sandbox disabled'}</span>}</div>
            <div className="mt-2 flex flex-wrap gap-1">{t.params.map((p: any) => <span key={p.name} className="mono text-[10.5px] border border-graphite-700 rounded px-1">{p.name}:{p.kind}{p.required ? '*' : ''}</span>)}</div>
            {t.homepage && <a href={t.homepage} target="_blank" rel="noreferrer" className="text-[11.5px] text-cyan-400 inline-flex items-center gap-1 mt-2">homepage <ExternalLink size={11} /></a>}
          </div>
        ))}</div>
      )}
      {tab === 'run' && <Panel className="max-w-3xl"><ToolRunForm onSubmitted={() => setTab('history')} /></Panel>}
      {tab === 'history' && <ExecutionsTable />}
    </div>
  )
}

export function ExecutionsTable({ engagementId }: { engagementId?: number }) {
  const { can } = useAuth()
  const q = useApi<any[]>(`/tools/executions${qs({ engagement_id: engagementId, limit: 200 })}`, { refreshOn: ['tools', 'approvals'] })
  const [open, setOpen] = useState<number | null>(null)
  const one = useApi<any>(open ? `/tools/executions/${open}` : null, { refreshOn: ['tools'] })
  const [err, setErr] = useState<string | null>(null)
  const x = one.data
  return (
    <>
      <ErrorBox error={q.error || err} />
      <Panel bodyClass="p-0 max-h-[640px] overflow-auto">
        {!q.data?.length ? <Empty>No executions recorded.</Empty> : (
          <table className="tbl"><thead><tr><th>ID</th><th>Tool</th><th>Target</th><th>Engagement</th><th>By</th><th>Impact</th><th>Status</th><th>Exit</th><th>When</th><th /></tr></thead><tbody>{q.data.map((e) => (
            <tr key={e.id} className="cursor-pointer" onClick={() => setOpen(e.id)}><td className="mono">#{e.id}</td><td>{e.tool}</td><td className="mono text-[11.5px]">{e.target}</td><td>{e.engagement_id ? `#${e.engagement_id}` : ''}</td><td className="text-[12px]">{e.requested_by}{e.actor_type === 'agent' ? ' (agent)' : ''}</td><td>{e.impact}</td><td><Status s={e.status} /></td><td>{e.exit_code ?? ''}</td><td className="text-[11.5px] text-graphite-400">{ago(e.created_at)}</td>
              <td onClick={(ev) => ev.stopPropagation()}>{can('tools:execute') && ['queued', 'awaiting_approval'].includes(e.status) && <button className="btn-ghost" onClick={async () => { setErr(null); try { await api.post(`/tools/executions/${e.id}/cancel`); q.reload() } catch (z) { setErr((z as Error).message) } }}><Square size={12} />Cancel</button>}</td></tr>
          ))}</tbody></table>
        )}
      </Panel>
      <Modal open={!!open} onClose={() => setOpen(null)} title={`Execution #${open}`} wide>
        {x && (
          <div className="space-y-3">
            <KV items={[['Tool', x.tool], ['Status', <Status key="s" s={x.status} />], ['Target', x.target], ['Engagement', x.engagement_id], ['Requested by', `${x.requested_by} (${x.actor_type})`], ['Impact', x.impact],
              ['Sandbox', x.sandbox], ['Approval', x.approval_id ? `#${x.approval_id}` : ''], ['Started', fmtDate(x.started_at)], ['Finished', fmtDate(x.finished_at)], ['Exit code', x.exit_code], ['Blocked because', x.block_reason]]} />
            <div className="label">argv (no shell)</div><Json value={x.argv?.join(' ')} />
            {x.stdout && <><div className="label">stdout</div><Json value={x.stdout} /></>}
            {x.stderr && <><div className="label">stderr</div><Json value={x.stderr} /></>}
            {x.parsed && Object.keys(x.parsed).length > 0 && <><div className="label">Parsed</div><Json value={x.parsed} /></>}
          </div>
        )}
      </Modal>
    </>
  )
}
