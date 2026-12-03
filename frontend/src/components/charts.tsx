import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { sevColor } from '../lib/format'

const axis = { stroke: '#5b6676', fontSize: 11, tickLine: false, axisLine: false }
const tip = { contentStyle: { background: '#0f131a', border: '1px solid #262e3a', borderRadius: 6, fontSize: 12 }, labelStyle: { color: '#b8c0cc' }, itemStyle: { color: '#dfe4ea' } }

const DAY = /^\d{4}-\d{2}-\d{2}$/

/** Daily series often skip days with no events: put those days back with zero values. */
export function fillDays(data: any[], x: string, keys: string[], minDays = 7): any[] {
  const days = data.map((d) => String(d[x] ?? '')).filter((v) => DAY.test(v)).sort()
  if (!days.length || days.length !== data.length) return data
  const byDay = new Map(data.map((d) => [String(d[x]), d]))
  const end = new Date(days[days.length - 1] + 'T00:00:00Z')
  let start = new Date(days[0] + 'T00:00:00Z')
  const minStart = new Date(end.getTime() - (minDays - 1) * 86400000)
  if (minStart < start) start = minStart
  const out: any[] = []
  for (let t = start.getTime(); t <= end.getTime() && out.length < 400; t += 86400000) {
    const day = new Date(t).toISOString().slice(0, 10)
    out.push(byDay.get(day) ?? { [x]: day, ...Object.fromEntries(keys.map((k) => [k, 0])) })
  }
  return out
}

export function TrendArea({ data, x, keys, height = 200 }: { data: any[]; x: string; keys: { key: string; color: string; label?: string }[]; height?: number }) {
  data = fillDays(data, x, keys.map((k) => k.key))
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <defs>{keys.map((k) => (
          <linearGradient key={k.key} id={`g-${k.key}`} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={k.color} stopOpacity={0.35} /><stop offset="100%" stopColor={k.color} stopOpacity={0} /></linearGradient>
        ))}</defs>
        <CartesianGrid stroke="#1c222c" vertical={false} />
        <XAxis dataKey={x} {...axis} tickFormatter={(v) => (DAY.test(String(v)) ? String(v).slice(5) : v)} />
        <YAxis {...axis} allowDecimals={false} />
        <Tooltip {...tip} />
        {keys.map((k) => <Area key={k.key} type="monotone" dataKey={k.key} name={k.label ?? k.key} stroke={k.color} fill={`url(#g-${k.key})`} strokeWidth={1.8} />)}
      </AreaChart>
    </ResponsiveContainer>
  )
}

export function Bars({ data, x, y, color = '#2f7bff', height = 200, horizontal, colorBy }: { data: any[]; x: string; y: string; color?: string; height?: number; horizontal?: boolean; colorBy?: (d: any) => string }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} layout={horizontal ? 'vertical' : 'horizontal'} margin={{ top: 8, right: 12, left: horizontal ? 8 : -18, bottom: 0 }}>
        <CartesianGrid stroke="#1c222c" horizontal={!horizontal} vertical={!!horizontal} />
        {horizontal ? <><XAxis type="number" {...axis} allowDecimals={false} /><YAxis type="category" dataKey={x} {...axis} width={150} interval={0} /></> : <><XAxis dataKey={x} {...axis} interval={data.length > 14 ? 'preserveStartEnd' : 0} /><YAxis {...axis} allowDecimals={false} /></>}
        <Tooltip {...tip} cursor={{ fill: 'rgba(47,123,255,.06)' }} />
        <Bar dataKey={y} fill={color} radius={horizontal ? [0, 3, 3, 0] : [3, 3, 0, 0]} maxBarSize={28}>
          {colorBy && data.map((d, i) => <Cell key={i} fill={colorBy(d)} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

export function SevDonut({ counts, height = 190 }: { counts: Record<string, number>; height?: number }) {
  const order = ['critical', 'high', 'medium', 'low', 'info']
  const rank = (k: string) => { const i = order.indexOf(k.toLowerCase()); return i < 0 ? order.length : i }
  const data = Object.entries(counts).filter(([, v]) => v > 0).map(([k, v]) => ({ name: k, value: v })).sort((a, b) => rank(a.name) - rank(b.name))
  const total = data.reduce((a, b) => a + b.value, 0)
  return (
    <div className="flex items-center gap-4">
      <div style={{ width: height, height }} className="relative shrink-0">
        <ResponsiveContainer>
          <PieChart>
            <Pie data={data} dataKey="value" animationDuration={500} innerRadius="62%" outerRadius="92%" stroke="#0f131a" strokeWidth={2} paddingAngle={2}>
              {data.map((d) => <Cell key={d.name} fill={sevColor[d.name] ?? '#5b6676'} />)}
            </Pie>
            <Tooltip {...tip} />
          </PieChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none"><div className="text-2xl font-semibold text-white">{total}</div><div className="text-[10px] uppercase tracking-wider text-graphite-400">total</div></div>
      </div>
      <ul className="space-y-1 text-[12px]">{data.map((d) => (
        <li key={d.name} className="flex items-center gap-2"><span className="w-2 h-2 rounded-sm" style={{ background: sevColor[d.name] ?? '#5b6676' }} /><span className="capitalize text-graphite-200 w-16">{d.name}</span><span className="tabular-nums text-graphite-100">{d.value}</span></li>
      ))}</ul>
    </div>
  )
}
