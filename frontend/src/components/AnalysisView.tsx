import { Link } from 'react-router-dom'
import { Badge, Json, KV, Note, ScoreBar } from './ui'

/** Static analysis result: hashes, type, entropy, PE, strings, IOCs, AI-integration artefacts, YARA. */
export function AnalysisView({ a }: { a: any }) {
  if (!a) return null
  const tone = a.verdict === 'malicious' ? 'red' : a.verdict === 'suspicious' ? 'orange' : 'green'
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3"><Badge tone={tone}>{a.verdict}</Badge><div className="w-48"><ScoreBar v={a.score} /></div><span className="text-graphite-400 text-[12px]">{a.type?.description}</span></div>
      <Note>{a.analysis_note}</Note>
      {a.reasons?.length > 0 && <ul className="text-[12.5px] text-graphite-200 list-disc ml-5">{a.reasons.map((r: string) => <li key={r}>{r}</li>)}</ul>}
      <div className="grid md:grid-cols-2 gap-4">
        <KV items={[['File', a.filename], ['Size', `${a.size} bytes`], ['MIME', a.type?.mime], ['Entropy', a.entropy], ['MD5', <span key="m" className="mono text-[11px]">{a.md5}</span>], ['SHA-1', <span key="s1" className="mono text-[11px]">{a.sha1}</span>], ['SHA-256', <span key="s" className="mono text-[11px] break-all">{a.sha256}</span>]]} />
        <div className="space-y-2">
          <div><div className="label">Extracted IOCs ({a.iocs?.length ?? 0})</div>{a.iocs?.map((i: any) => <div key={i.value} className="text-[12px]"><Badge tone="blue">{i.type}</Badge> <Link className="mono hover:text-cyan-300" to={`/intel?analyze=${encodeURIComponent(i.value)}`}>{i.value}</Link></div>)}</div>
          {a.suspicious_strings?.length > 0 && <div><div className="label">Suspicious strings</div><div className="flex flex-wrap gap-1">{a.suspicious_strings.map((s: string) => <Badge key={s} tone="orange">{s}</Badge>)}</div></div>}
          {a.suspicious_apis?.length > 0 && <div><div className="label">Suspicious imports</div><div className="flex flex-wrap gap-1">{a.suspicious_apis.map((s: string) => <Badge key={s} tone="orange">{s}</Badge>)}</div></div>}
        </div>
      </div>
      {a.ai_artifacts && Object.keys(a.ai_artifacts).length > 0 && (
        <div><div className="label">AI integration artefacts (CAIRN-style detection)</div>
          <p className="text-[11.5px] text-graphite-400 mb-1">Embedded LLM API keys (prefix only), endpoints, model names and prompt fragments. These indicate a sample that calls an AI service at runtime.</p><Json value={a.ai_artifacts} /></div>
      )}
      {a.pe && <div><div className="label">PE header</div><Json value={a.pe} /></div>}
      {a.yara && <div><div className="label">YARA</div><Json value={a.yara} /></div>}
      {a.strings_sample?.length > 0 && <div><div className="label">Strings ({a.strings_count}, sample)</div><Json value={a.strings_sample.join('\n')} /></div>}
    </div>
  )
}
