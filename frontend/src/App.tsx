import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import Layout from './components/Layout'
import { Loading } from './components/ui'
import { useAuth } from './lib/auth'
import ChangePassword from './pages/ChangePassword'
import Login from './pages/Login'
import LoginSso from './pages/LoginSso'

const P = {
  Overview: lazy(() => import('./pages/Overview')),
  Command: lazy(() => import('./pages/CommandCenter')),
  Intel: lazy(() => import('./pages/ThreatIntel')),
  Map: lazy(() => import('./pages/ThreatMap')),
  Soc: lazy(() => import('./pages/SocOperations')),
  Incidents: lazy(() => import('./pages/Incidents')),
  Hunting: lazy(() => import('./pages/Hunting')),
  Agents: lazy(() => import('./pages/AgentCenter')),
  Autonomous: lazy(() => import('./pages/Autonomous')),
  Pentest: lazy(() => import('./pages/Pentest')),
  Vulns: lazy(() => import('./pages/Vulnerabilities')),
  Network: lazy(() => import('./pages/Network')),
  Cloud: lazy(() => import('./pages/Cloud')),
  Forensics: lazy(() => import('./pages/Forensics')),
  Malware: lazy(() => import('./pages/Malware')),
  Detection: lazy(() => import('./pages/Detection')),
  Automation: lazy(() => import('./pages/Automation')),
  Reports: lazy(() => import('./pages/Reports')),
  Integrations: lazy(() => import('./pages/Integrations')),
  Tools: lazy(() => import('./pages/Tools')),
  Users: lazy(() => import('./pages/Users')),
  Organisations: lazy(() => import('./pages/Organisations')),
  Audit: lazy(() => import('./pages/Audit')),
  Settings: lazy(() => import('./pages/Settings')),
}

export function Guard() {
  const { me, loading } = useAuth()
  const loc = useLocation()
  if (loading) return <div className="h-full flex items-center justify-center"><Loading /></div>
  if (!me) return <Navigate to="/login" state={{ from: loc.pathname + loc.search }} replace />
  if (me.must_change_password) return <Navigate to="/change-password" replace />
  return <Layout />
}

const routes: [string, React.ComponentType][] = [
  ['/', P.Overview], ['/command', P.Command], ['/intel', P.Intel], ['/map', P.Map], ['/soc', P.Soc], ['/incidents', P.Incidents],
  ['/hunting', P.Hunting], ['/agents', P.Agents], ['/autonomous', P.Autonomous], ['/pentest', P.Pentest], ['/vulns', P.Vulns],
  ['/network', P.Network], ['/cloud', P.Cloud], ['/forensics', P.Forensics], ['/malware', P.Malware], ['/detection', P.Detection],
  ['/automation', P.Automation], ['/reports', P.Reports], ['/integrations', P.Integrations], ['/tools', P.Tools], ['/users', P.Users], ['/organisations', P.Organisations],
  ['/audit', P.Audit], ['/settings', P.Settings],
]

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/login/sso" element={<LoginSso />} />
      <Route path="/change-password" element={<ChangePassword />} />
      <Route element={<Guard />}>
        {routes.map(([path, C]) => <Route key={path} path={path} element={<Suspense fallback={<Loading />}><C /></Suspense>} />)}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
