import * as maplibregl from 'maplibre-gl'
import 'maplibre-gl/dist/maplibre-gl.css'
import workerUrl from 'maplibre-gl/dist/maplibre-gl-worker.mjs?url'
import { feature } from 'topojson-client'
import countries from 'world-atlas/countries-110m.json'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Bars } from '../components/charts'
import { Badge, Demo, Empty, ErrorBox, Note, PageHeader, Panel, Sev } from '../components/ui'
import { qs } from '../lib/api'
import { ago, sevColor } from '../lib/format'
import { useApi } from '../lib/hooks'

// Country polygons are bundled (world-atlas, Natural Earth 110m): the map needs no external tile server.
// The worker is self-contained; serve it as a static asset so bundling does not break its relative URL.
maplibregl.setWorkerUrl(workerUrl)

const allCountries = feature(countries as any, (countries as any).objects.countries) as unknown as GeoJSON.FeatureCollection
// Antarctica and Fiji cross the antimeridian in the 110m dataset and draw stray lines on a flat projection.
// Russia's eastern tip also wraps: rings spanning more than 270 degrees of longitude are unwrapped past 180 (off-screen
// on this flat map) instead of drawing a line across the whole world.
const unwrap = (ring: number[][]) => {
  const lons = ring.map((c) => c[0])
  return Math.max(...lons) - Math.min(...lons) > 270 ? ring.map(([x, y]) => [x < 0 ? x + 360 : x, y]) : ring
}
const fixGeometry = (g: GeoJSON.Geometry): GeoJSON.Geometry =>
  g.type === 'Polygon' ? { ...g, coordinates: g.coordinates.map(unwrap) }
    : g.type === 'MultiPolygon' ? { ...g, coordinates: g.coordinates.map((poly) => poly.map(unwrap)) } : g
const world: GeoJSON.FeatureCollection = {
  ...allCountries,
  features: allCountries.features.filter((f) => !['010', '242'].includes(String(f.id))).map((f) => ({ ...f, geometry: fixGeometry(f.geometry) })),
}

export default function ThreatMap() {
  const [f, setF] = useState({ hours: '168', severity: '', type: '' })
  const q = useApi<{ points: any[] }>(`/map/points${qs(f)}`, { refreshOn: ['intel'], interval: 60000 })
  const el = useRef<HTMLDivElement>(null)
  const map = useRef<maplibregl.Map | null>(null)
  const [ready, setReady] = useState(false)
  const [sel, setSel] = useState<any | null>(null)
  const points = q.data?.points ?? []

  useEffect(() => {
    if (!el.current) return
    const m = new maplibregl.Map({
      container: el.current,
      style: {
        version: 8,
        sources: { world: { type: 'geojson', data: world } },
        layers: [
          { id: 'bg', type: 'background', paint: { 'background-color': '#05070a' } },
          { id: 'land', type: 'fill', source: 'world', paint: { 'fill-color': '#121821', 'fill-outline-color': '#232c39' } },
          { id: 'borders', type: 'line', source: 'world', paint: { 'line-color': '#26303e', 'line-width': 0.6 } },
        ],
      },
      center: [15, 25], zoom: 1.3, attributionControl: false, renderWorldCopies: false,
    })
    m.addControl(new maplibregl.NavigationControl({ showCompass: false }), 'top-right')
    m.on('load', () => {
      m.addSource('pts', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } })
      m.addLayer({ id: 'halo', type: 'circle', source: 'pts', paint: { 'circle-radius': ['+', 8, ['/', ['get', 'risk'], 6]], 'circle-color': ['get', 'color'], 'circle-opacity': 0.14, 'circle-blur': 0.6 } })
      m.addLayer({ id: 'dot', type: 'circle', source: 'pts', paint: { 'circle-radius': ['+', 3, ['/', ['get', 'risk'], 20]], 'circle-color': ['get', 'color'], 'circle-stroke-color': '#05070a', 'circle-stroke-width': 1 } })
      m.on('click', 'dot', (e: any) => { const p = e.features?.[0]?.properties; if (p) setSel(JSON.parse(p.raw)) })
      m.on('mouseenter', 'dot', () => { m.getCanvas().style.cursor = 'pointer' })
      m.on('mouseleave', 'dot', () => { m.getCanvas().style.cursor = '' })
      setReady(true)
    })
    map.current = m
    return () => { m.remove(); map.current = null }
  }, [])

  useEffect(() => {
    const src = map.current?.getSource('pts') as maplibregl.GeoJSONSource | undefined
    if (!ready || !src) return
    src.setData({ type: 'FeatureCollection', features: points.map((p) => ({ type: 'Feature', geometry: { type: 'Point', coordinates: [p.lon, p.lat] }, properties: { risk: p.risk, color: sevColor[p.severity] ?? '#22d3ee', raw: JSON.stringify(p) } })) })
  }, [points, ready])

  const byCountry = useMemo(() => {
    const c: Record<string, number> = {}
    points.forEach((p) => { c[p.country || '??'] = (c[p.country || '??'] || 0) + 1 })
    return Object.entries(c).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([country, n]) => ({ country, n }))
  }, [points])
  const demo = points.some((p) => p.is_demo || p.geo_source === 'demo')

  return (
    <div>
      <PageHeader title="Global Threat Map" subtitle="Geolocated indicators with sightings or risk, from the intelligence base. Location comes from GeoLite2 when configured, otherwise from the indicator record." />
      <div className="flex flex-wrap gap-2 mb-3">
        <select className="input w-36" value={f.hours} onChange={(e) => setF({ ...f, hours: e.target.value })}><option value="24">last 24 h</option><option value="168">last 7 days</option><option value="720">last 30 days</option><option value="8760">last year</option></select>
        <select className="input w-36" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}><option value="">all severities</option>{['critical', 'high', 'medium', 'low'].map((s) => <option key={s}>{s}</option>)}</select>
        <select className="input w-36" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}><option value="">all types</option>{['ipv4', 'ipv6', 'domain', 'url', 'sha256'].map((s) => <option key={s}>{s}</option>)}</select>
        <span className="text-graphite-400 self-center text-[12px] ml-2">{points.length} located indicator(s)</span>
      </div>
      {demo && <div className="mb-3"><Note tone="orange">Points marked DEMO use positions assigned by the seed script. They illustrate the map and are not observed attack sources.</Note></div>}
      <ErrorBox error={q.error} />
      <div className="grid xl:grid-cols-[1fr_340px] gap-4">
        <div className="panel overflow-hidden relative h-[560px]"><div ref={el} className="w-full h-full" />
          <div className="absolute left-3 bottom-3 flex gap-2 text-[11px] bg-ink/80 px-2 py-1 rounded border border-graphite-700">{['critical', 'high', 'medium', 'low'].map((s) => <span key={s} className="flex items-center gap-1"><span className="w-2 h-2 rounded-full" style={{ background: sevColor[s] }} />{s}</span>)}</div>
        </div>
        <div className="space-y-4">
          <Panel title="Selected">
            {sel ? (
              <div className="space-y-1.5 text-[12.5px]">
                <div className="mono break-all text-white">{sel.value} <Demo on={sel.is_demo} /></div>
                <div className="flex gap-2"><Badge tone="blue">{sel.type}</Badge><Sev s={sel.severity} /><Badge>risk {sel.risk}</Badge></div>
                <div className="text-graphite-300">{sel.country}{sel.city ? `, ${sel.city}` : ''} · location source: {sel.geo_source}</div>
                <div className="text-graphite-300">{sel.sightings} sighting(s) · last {ago(sel.last_seen)}</div>
                {sel.actor && <div className="text-graphite-300">Actor: {sel.actor}</div>}
                <a className="text-cyan-400 text-[12px]" href={`/intel?analyze=${encodeURIComponent(sel.value)}`}>analyse</a>
              </div>
            ) : <Empty>Select a point on the map.</Empty>}
          </Panel>
          <Panel title="By country">{byCountry.length ? <Bars horizontal height={240} data={byCountry} x="country" y="n" color="#22d3ee" /> : <Empty />}</Panel>
        </div>
      </div>
    </div>
  )
}
