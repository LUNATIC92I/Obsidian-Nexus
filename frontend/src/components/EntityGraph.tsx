import { Background, Controls, ReactFlow, type Edge, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { useMemo } from 'react'

const COLORS: Record<string, string> = { host: '#2f7bff', ip: '#22d3ee', user: '#2ecc8f', domain: '#ff7a1a', process: '#b47cff', hash: '#f5c542', url: '#ff9447' }

/** Concentric layout by entity type: hosts in the centre ring, other types on outer rings. */
export function EntityGraph({ nodes, edges, onSelect, height = 520 }: { nodes: any[]; edges: any[]; onSelect?: (n: any) => void; height?: number }) {
  const { n, e } = useMemo(() => {
    const order = ['host', 'user', 'ip', 'process', 'domain', 'hash', 'url']
    const groups: Record<string, any[]> = {}
    nodes.forEach((x) => { (groups[x.type] ??= []).push(x) })
    const out: Node[] = []
    let ring = 0
    order.concat(Object.keys(groups).filter((k) => !order.includes(k))).forEach((t) => {
      const g = groups[t]
      if (!g?.length) return
      const r = ring === 0 && g.length === 1 ? 0 : 140 + ring * 150
      g.forEach((x, i) => {
        const a = (2 * Math.PI * i) / g.length + ring * 0.4
        const size = Math.min(1 + Math.log10(1 + (x.count || 1)) * 0.35, 1.8)
        out.push({
          id: x.id, position: { x: Math.cos(a) * r, y: Math.sin(a) * r }, data: { label: x.label, raw: x },
          style: { background: '#0f131a', color: '#dfe4ea', border: `1px solid ${COLORS[t] ?? '#5b6676'}`, borderRadius: 6, fontSize: 10.5 * size, padding: '4px 8px', width: 'auto', maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
        })
      })
      ring++
    })
    const es: Edge[] = edges.map((x, i) => ({ id: `e${i}`, source: x.source, target: x.target, label: x.relation, style: { stroke: '#3a4452', strokeWidth: Math.min(1 + Math.log2(1 + (x.weight || 1)) * 0.4, 4) }, labelStyle: { fill: '#8892a2', fontSize: 9 }, labelBgStyle: { fill: '#0a0d12' } }))
    return { n: out, e: es }
  }, [nodes, edges])
  return (
    <div style={{ height }} className="rounded-md border border-graphite-700 bg-ink">
      <ReactFlow nodes={n} edges={e} fitView nodesConnectable={false} onNodeClick={(_, node) => onSelect?.(node.data.raw)} proOptions={{ hideAttribution: true }}>
        <Background color="#1c222c" gap={24} />
        <Controls showInteractive={false} />
      </ReactFlow>
      <div className="flex flex-wrap gap-3 px-3 py-1.5 text-[11px] text-graphite-300 border-t border-graphite-800">{Object.entries(COLORS).map(([k, c]) => <span key={k} className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm" style={{ background: c }} />{k}</span>)}</div>
    </div>
  )
}
