import QRCode from 'qrcode'
import { KeyRound, LogOut, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { KillSwitch } from '../components/KillSwitch'
import { Badge, Busy, Empty, ErrorBox, Field, Json, KV, Note, PageHeader, Panel, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, fmtDate } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

export default function Settings() {
  const { can, me } = useAuth()
  const [tab, setTab] = useState<'account' | 'system'>('account')
  return (
    <div>
      <PageHeader title="System Settings" subtitle="Your account security (password, MFA, sessions) and, for administrators, platform configuration and runtime status." />
      {me?.must_change_password && <div className="mb-4"><Note tone="orange">Your password was set by an administrator or at bootstrap. Change it now.</Note></div>}
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'account', label: 'My account' }, ...(can('settings:read') ? [{ key: 'system' as const, label: 'Platform' }] : [])]} />
      {tab === 'account' ? <Account /> : <System />}
    </div>
  )
}

function Account() {
  const { me, reload } = useAuth()
  const [pw, setPw] = useState({ current_password: '', new_password: '', confirm: '' })
  const chg = useAction(async () => { if (pw.new_password !== pw.confirm) throw new Error('Passwords do not match'); const r = await api.post('/auth/password', { current_password: pw.current_password, new_password: pw.new_password }); await reload(); return r })
  const setup = useAction(() => api.post('/auth/mfa/setup'))
  const [code, setCode] = useState('')
  const enable = useAction(async () => { const r = await api.post('/auth/mfa/enable', { code }); await reload(); return r })
  const disable = useAction(async () => { const r = await api.post('/auth/mfa/disable', { code }); await reload(); return r })
  const sessions = useApi<any[]>('/auth/sessions')
  const [qr, setQr] = useState<string | null>(null)
  const s = setup.result as any
  useEffect(() => { if (s?.otpauth_uri) QRCode.toDataURL(s.otpauth_uri, { margin: 1, width: 180, color: { dark: '#dfe4ea', light: '#0a0d12' } }).then(setQr) }, [s])
  return (
    <div className="grid xl:grid-cols-3 gap-4">
      {me?.auth_source && me.auth_source !== 'local' ? (
        <Panel title="Sign-in" className="xl:col-span-2">
          <p className="text-[12.5px] text-graphite-200">This account signs in through the organisation's identity provider. Its password, multi-factor
            authentication and role are managed there; the role is updated at each sign-in.</p>
        </Panel>
      ) : <>
      <Panel title="Change password">
          <div className="space-y-2">
            <Field label="Current password"><input className="input" type="password" autoComplete="current-password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} /></Field>
            <Field label="New password"><input className="input" type="password" autoComplete="new-password" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} /></Field>
            <Field label="Confirm"><input className="input" type="password" autoComplete="new-password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} /></Field>
            <p className="text-[11px] text-graphite-400">At least 12 characters with three of: lowercase, uppercase, digit, symbol. Other sessions are revoked.</p>
            <ErrorBox error={chg.error} />{chg.result ? <Note>Password changed.</Note> : null}
            <Busy busy={chg.busy} className="btn-primary" onClick={() => chg.run()}><KeyRound size={14} />Change</Busy>
          </div>
        </Panel>
        <Panel title="Multi-factor authentication (TOTP)">
          {me?.mfa_enabled ? (
            <div className="space-y-2"><div className="flex items-center gap-2 text-ok"><ShieldCheck size={15} />MFA is enabled.</div>
              <Field label="Enter a current code to disable"><input className="input mono" value={code} onChange={(e) => setCode(e.target.value)} /></Field>
              <ErrorBox error={disable.error} /><Busy busy={disable.busy} className="btn-ghost" onClick={() => disable.run()}>Disable MFA</Busy></div>
          ) : (
            <div className="space-y-2">
              {!s && <Busy busy={setup.busy} className="btn-primary" onClick={() => setup.run()}>Set up MFA</Busy>}
              {s && <>
                <p className="text-[12.5px] text-graphite-200">Scan the code with an authenticator app (any RFC 6238 TOTP app), then enter the 6-digit code.</p>
                {qr && <img src={qr} alt="TOTP QR code" className="rounded border border-graphite-700" />}
                <div className="mono text-[11px] break-all text-graphite-300">secret: {s.secret}</div>
                <Field label="Code"><input className="input mono tracking-widest" value={code} onChange={(e) => setCode(e.target.value)} /></Field>
                <ErrorBox error={enable.error} /><Busy busy={enable.busy} className="btn-primary" onClick={() => enable.run()}>Verify and enable</Busy>
              </>}
              <ErrorBox error={setup.error} />
            </div>
          )}
        </Panel>
      </>}
      <Panel title="Active sessions" bodyClass="p-0">
        <ErrorBox error={sessions.error} />
        {!sessions.data?.length ? <Empty /> : sessions.data.map((x) => (
          <div key={x.id} className="px-3 py-2 border-b border-graphite-800 text-[12px] flex justify-between gap-2">
            <div><div className="mono">{x.ip}</div><div className="text-graphite-400 truncate max-w-[220px]" title={x.user_agent}>{x.user_agent}</div><div className="text-graphite-400">since {fmtDate(x.created_at)} · seen {ago(x.last_seen)}</div></div>
            {x.current ? <Badge tone="cyan">this session</Badge> : <button className="btn-ghost" onClick={async () => { await api.del(`/auth/sessions/${x.id}`); sessions.reload() }}><LogOut size={12} />Revoke</button>}
          </div>
        ))}
      </Panel>
    </div>
  )
}

function System() {
  const { can } = useAuth()
  const st = useApi<any>('/settings')
  const sys = useApi<any>('/system/status', { refreshOn: ['jobs', 'system'] })
  const health = useApi<any>('/health')
  const [ret, setRet] = useState<{ events_days: string; ttl: string } | null>(null)
  useEffect(() => { if (st.data && !ret) setRet({ events_days: String(st.data.retention.events_days), ttl: String(st.data.ioc_default_ttl_days) }) }, [st.data, ret])
  const save = useAction(() => api.put('/settings', { retention: { events_days: Number(ret!.events_days) }, ioc_default_ttl_days: Number(ret!.ttl) }))
  const d = st.data
  return (
    <div className="space-y-4">
      <ErrorBox error={st.error} />
      {d && (
        <div className="grid xl:grid-cols-3 gap-4">
          <Panel title="Runtime">
            <KV items={[['Version', health.data?.version], ['Environment', d.environment], ['Job queue', d.queue_backend], ['Event store', d.event_store], ['Object storage', d.storage_backend], ['GeoIP database', d.geoip ? 'loaded' : 'not configured'], ['API rate limit', `${d.rate_limit_per_minute}/min per client`],
              ['Jobs', Object.entries(sys.data?.jobs ?? {}).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'], ['Pending approvals', sys.data?.pending_approvals]]} />
            <p className="text-[11px] text-graphite-400 mt-3">Set through ONX_* environment variables (see .env.example); restart required.</p>
          </Panel>
          <Panel title="Sign-in, sandbox and language model">
            <KV items={[['Sandbox', d.sandbox.mode], ['Tool network', d.sandbox.network], ['Tool timeout', `${d.sandbox.timeout_s}s`], ['Docker CLI', d.sandbox.docker_cli ? 'available' : 'missing'],
              ['Single sign-on', d.sso?.enabled ? `OIDC, ${d.sso.issuer}` : 'not configured'],
              ...(d.sso?.enabled ? [['SSO role claim', `${d.sso.role_claim}${d.sso.default_role ? `, default ${d.sso.default_role}` : ', unmapped users refused'}`] as [string, string],
                ['SSO MFA required', d.sso.require_mfa ? 'yes' : 'no'] as [string, string]] : []),
              ['LLM provider', d.llm.provider], ['LLM model', d.llm.model ?? 'n/a'], ['LLM reachable config', d.llm.available ? 'yes' : 'no'], ['Token budget / run', d.llm.max_tokens_per_run]]} />
          </Panel>
          <Panel title="Emergency controls">
            <div className="space-y-3"><KillSwitch />{d.kill_switch?.engaged && <Json value={d.kill_switch} />}
              <p className="text-[11.5px] text-graphite-400">Engaging the kill switch stops agents, missions, workflows and tool executions at their next checkpoint and refuses new ones. Any user with agents:read can engage it; only settings:admin can release it.</p></div>
          </Panel>
          <Panel title="Retention and intelligence defaults" className="xl:col-span-3">
            {ret && <div className="flex flex-wrap gap-3 items-end">
              <Field label="Event retention (days)"><input className="input w-32" value={ret.events_days} onChange={(e) => setRet({ ...ret, events_days: e.target.value })} disabled={!can('settings:admin')} /></Field>
              <Field label="Default IOC lifetime (days)"><input className="input w-32" value={ret.ttl} onChange={(e) => setRet({ ...ret, ttl: e.target.value })} disabled={!can('settings:admin')} /></Field>
              {can('settings:admin') && <Busy busy={save.busy} className="btn-primary" onClick={async () => { await save.run(); st.reload() }}>Save</Busy>}
              <ErrorBox error={save.error} />
            </div>}
            <p className="text-[11.5px] text-graphite-400 mt-3">Events older than the retention period are purged by the maintenance job (hourly). {d?.retention?.last_run?.ts ? `Last purge ${fmtDate(d.retention.last_run.ts)}: ${d.retention.last_run.purged} event(s).` : 'No purge has run yet.'} The audit log is never purged by the application; archive it externally if required.</p>
          </Panel>
        </div>
      )}
    </div>
  )
}
