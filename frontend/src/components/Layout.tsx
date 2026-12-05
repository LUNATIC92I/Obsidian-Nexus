import clsx from 'clsx'
import {
  Activity, BarChart3, Bell, Bot, Bug, Building2, Cloud, Crosshair, FileText, Fingerprint, Gauge, Globe2, GitBranch, Hexagon, KeyRound, LayoutDashboard,
  LogOut, Network, Plug, Power, Radar, ScrollText, Search, Settings, ShieldAlert, ShieldCheck, Siren, Target, Users, Workflow, Wrench,
} from 'lucide-react'
import { useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { useAuth } from '../lib/auth'
import { useApi } from '../lib/hooks'
import { useLiveState } from '../lib/live'
import { LiveFeed } from './LiveFeed'

export const NAV: { group: string; items: { to: string; label: string; icon: React.ElementType; perm?: string; platform?: boolean }[] }[] = [
  { group: 'Command', items: [
    { to: '/', label: 'Overview', icon: LayoutDashboard },
    { to: '/command', label: 'Command Center', icon: Gauge, perm: 'soc:read' },
    { to: '/map', label: 'Global Threat Map', icon: Globe2, perm: 'intel:read' },
  ] },
  { group: 'Intelligence', items: [
    { to: '/intel', label: 'Threat Intelligence', icon: Radar, perm: 'intel:read' },
    { to: '/hunting', label: 'Threat Hunting', icon: Crosshair, perm: 'hunting:read' },
    { to: '/detection', label: 'Detection Engineering', icon: ShieldCheck, perm: 'detection:read' },
    { to: '/network', label: 'Network Intelligence', icon: Network, perm: 'network:read' },
    { to: '/cloud', label: 'Cloud Security', icon: Cloud, perm: 'cloud:read' },
  ] },
  { group: 'Operations', items: [
    { to: '/soc', label: 'SOC Operations', icon: Activity, perm: 'soc:read' },
    { to: '/incidents', label: 'Incident Management', icon: Siren, perm: 'incidents:read' },
    { to: '/vulns', label: 'Vulnerability Management', icon: ShieldAlert, perm: 'vulns:read' },
    { to: '/pentest', label: 'Pentest Workspace', icon: Target, perm: 'engagements:read' },
    { to: '/forensics', label: 'Digital Forensics', icon: Fingerprint, perm: 'forensics:read' },
    { to: '/malware', label: 'Malware Analysis', icon: Bug, perm: 'malware:execute' },
  ] },
  { group: 'Agents & Automation', items: [
    { to: '/agents', label: 'AI Agent Center', icon: Bot, perm: 'agents:read' },
    { to: '/autonomous', label: 'Autonomous Operations', icon: GitBranch, perm: 'agents:read' },
    { to: '/automation', label: 'Automation Workflows', icon: Workflow, perm: 'automation:read' },
    { to: '/tools', label: 'Tool Registry', icon: Wrench, perm: 'tools:read' },
  ] },
  { group: 'Platform', items: [
    { to: '/reports', label: 'Reports Center', icon: FileText, perm: 'reports:read' },
    { to: '/integrations', label: 'Integrations Hub', icon: Plug, perm: 'integrations:read' },
    { to: '/users', label: 'User Management', icon: Users, perm: 'users:read' },
    { to: '/organisations', label: 'Organisations', icon: Building2, perm: 'users:admin', platform: true },
    { to: '/audit', label: 'Audit Logs', icon: ScrollText, perm: 'audit:read' },
    { to: '/settings', label: 'System Settings', icon: Settings },
  ] },
]

export default function Layout() {
  const { me, can, logout } = useAuth()
  const nav = useNavigate()
  const ls = useLiveState()
  const [feed, setFeed] = useState(false)
  const status = useApi<{ pending_approvals: number; kill_switch: boolean }>('/system/status', { refreshOn: ['approvals', 'system'], interval: 60000 })
  const [q, setQ] = useState('')
  return (
    <div className="h-full flex">
      <aside className="w-60 shrink-0 bg-ink border-r border-graphite-800 flex flex-col">
        <div className="px-4 h-14 flex items-center gap-2 border-b border-graphite-800">
          <Hexagon size={22} className="text-cyan-400" strokeWidth={1.6} />
          <div className="leading-tight">
            <div className="text-[13px] font-semibold tracking-[0.22em] text-white">OBSIDIAN</div>
            <div className="text-[10px] tracking-[0.36em] text-cyan-400 -mt-0.5">NEXUS</div>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto py-3">
          {NAV.map((g) => {
            const items = g.items.filter((i) => (!i.perm || can(i.perm)) && (!i.platform || me?.tenant?.platform))
            if (!items.length) return null
            return (
              <div key={g.group} className="mb-3">
                <div className="px-4 mb-1 text-[10px] uppercase tracking-[0.2em] text-graphite-400">{g.group}</div>
                {items.map(({ to, label, icon: I }) => (
                  <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => clsx('flex items-center gap-2.5 px-4 py-[6px] text-[12.5px] border-l-2 transition',
                    isActive ? 'border-cyan-400 bg-volt-500/10 text-white' : 'border-transparent text-graphite-300 hover:text-white hover:bg-graphite-900')}>
                    <I size={15} strokeWidth={1.8} />{label}
                  </NavLink>
                ))}
              </div>
            )
          })}
        </nav>
        <div className="border-t border-graphite-800 p-3 text-[11.5px]">
          <div className="flex items-center justify-between">
            <div className="min-w-0"><div className="text-graphite-100 truncate">{me?.full_name || me?.username}</div><div className="text-graphite-400">{me?.role}{me?.mfa_enabled ? ' · MFA' : ''}</div>{me?.tenant && <div className="text-cyan-400/80 truncate" title="Organisation">{me.tenant.name}</div>}</div>
            <button title="Sign out" onClick={async () => { await logout(); nav('/login') }} className="text-graphite-300 hover:text-white"><LogOut size={15} /></button>
          </div>
        </div>
      </aside>
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 shrink-0 border-b border-graphite-800 bg-ink/80 backdrop-blur flex items-center gap-3 px-5">
          <form className="relative flex-1 max-w-md" onSubmit={(e) => { e.preventDefault(); if (q.trim()) nav(`/intel?analyze=${encodeURIComponent(q.trim())}`) }}>
            <Search size={14} className="absolute left-2.5 top-2.5 text-graphite-400" />
            <input value={q} onChange={(e) => setQ(e.target.value)} className="input pl-8" placeholder="Analyse an IOC: IP, domain, URL, hash" />
          </form>
          <div className="flex-1" />
          {status.data?.kill_switch && <NavLink to="/agents" className="chip border-crit/60 text-crit bg-crit/10 py-1"><Power size={12} /> AGENT KILL SWITCH ENGAGED</NavLink>}
          <NavLink to="/agents?tab=approvals" className="relative btn-ghost" title="Pending approvals">
            <KeyRound size={14} /> Approvals
            {!!status.data?.pending_approvals && <span className="absolute -top-1.5 -right-1.5 bg-flare-500 text-black text-[10px] font-bold rounded-full px-1.5">{status.data.pending_approvals}</span>}
          </NavLink>
          <button onClick={() => setFeed((f) => !f)} className="btn-ghost" title="Live event stream">
            <Bell size={14} /> Live
            <span className={clsx('w-2 h-2 rounded-full', ls === 'live' ? 'bg-ok' : ls === 'connecting' ? 'bg-flare-500' : 'bg-graphite-500')} />
          </button>
          <span className="text-graphite-400 hidden xl:flex items-center gap-1 text-[11px]"><BarChart3 size={12} /> v1.0</span>
        </header>
        <div className="flex-1 min-h-0 flex">
          <main className="flex-1 min-w-0 overflow-y-auto p-6 grid-bg"><Outlet /></main>
          {feed && <LiveFeed onClose={() => setFeed(false)} />}
        </div>
      </div>
    </div>
  )
}
