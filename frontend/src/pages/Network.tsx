import { useState } from 'react'
import { Link } from 'react-router-dom'
import { AgentButton } from '../components/AgentButton'
import { Bars } from '../components/charts'
import { EntityGraph } from '../components/EntityGraph'
import { Badge, Empty, ErrorBox, PageHeader, Panel, ScoreBar, Stat } from '../components/ui'
import { useApi } from '../lib/hooks'

const PORTS: Record<number, string> = { 22: 'ssh', 25: 'smtp', 53: 'dns', 80: 'http', 88: 'kerberos', 135: 'msrpc', 139: 'netbios', 389: 'ldap', 443: 'https', 445: 'smb', 1433: 'mssql', 3306: 'mysql', 3389: 'rdp', 5985: 'winrm', 8080: 'http-alt' }

export default function Network() {
  const [hours, setHours] = useState(72)
  const q = useApi<any>(`/network/summary?hours=${hours}`, { refreshOn: ['events'] })
  const g = useApi<any>(`/investigate/graph?hours=${hours}`)
  const d = q.data
  return (
    <div>
      <PageHeader title="Network Intelligence" subtitle="Flows and DNS from ingested network telemetry (Sysmon, Zeek, firewall, Defender): destinations, ports, rare domains, and matches with known indicators."
        actions={<><select className="input w-32" value={hours} onChange={(e) => setHours(Number(e.target.value))}><option value={24}>24 h</option><option value={72}>3 days</option><option value={168}>7 days</option><option value={720}>30 days</option></select>
          <AgentButton agent="network_security" action="analyze" params={{ days: Math.max(1, Math.round(hours / 24)) }} label="Network agent analysis" /></>} />
      <ErrorBox error={q.error} />
      {d && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <Stat label="Network / DNS events" value={d.events} tone="cyan" /><Stat label="External destinations" value={d.external_destinations.length} tone="blue" />
            <Stat label="Known-bad destinations" value={d.external_destinations.filter((x: any) => x.ioc).length} tone="red" /><Stat label="Distinct ports" value={d.top_ports.length} tone="grey" />
          </div>
          <div className="grid xl:grid-cols-3 gap-4">
            <Panel title="Top destination ports"><Bars horizontal height={300} data={d.top_ports.slice(0, 12).map(([p, n]: [number, number]) => ({ p: `${p} ${PORTS[p] ?? ''}`, n }))} x="p" y="n" /></Panel>
            <Panel title="External destinations" bodyClass="p-0 max-h-[340px] overflow-auto">
              {!d.external_destinations.length ? <Empty>No external destinations in this window.</Empty> : (
                <table className="tbl"><tbody>{d.external_destinations.map((x: any) => <tr key={x.ip}><td className="mono"><Link className="hover:text-cyan-300" to={`/intel?analyze=${x.ip}`}>{x.ip}</Link></td><td className="tabular-nums">{x.count}</td><td>{x.ioc ? <Badge tone="red">IOC</Badge> : ''}</td><td className="w-28">{x.risk != null && <ScoreBar v={x.risk} />}</td></tr>)}</tbody></table>
              )}
            </Panel>
            <Panel title="Top DNS queries" bodyClass="p-0 max-h-[340px] overflow-auto">
              <table className="tbl"><tbody>{d.top_dns.map(([dom, n]: [string, number]) => <tr key={dom}><td className="mono text-[11.5px] break-all"><Link className="hover:text-cyan-300" to={`/intel?analyze=${encodeURIComponent(dom)}`}>{dom}</Link></td><td className="tabular-nums">{n}</td></tr>)}</tbody></table>
            </Panel>
          </div>
          <div className="grid xl:grid-cols-[360px_1fr] gap-4">
            <Panel title="Internal flows" bodyClass="p-0 max-h-[540px] overflow-auto"><table className="tbl"><tbody>{d.internal_flows.map(([f, n]: [string, number]) => <tr key={f}><td className="mono text-[11.5px]">{f}</td><td className="tabular-nums">{n}</td></tr>)}</tbody></table></Panel>
            <Panel title="Relationship graph" bodyClass="p-2">{g.data?.nodes?.length ? <EntityGraph nodes={g.data.nodes} edges={g.data.edges} /> : <Empty />}</Panel>
          </div>
        </div>
      )}
    </div>
  )
}
