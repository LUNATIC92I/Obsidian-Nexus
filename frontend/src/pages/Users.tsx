import { Plus } from 'lucide-react'
import { useState } from 'react'
import { Badge, Busy, Empty, ErrorBox, Field, Modal, Note, PageHeader, Panel, Status, Tabs } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, splitList } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

export default function Users() {
  const { can, me } = useAuth()
  const [tab, setTab] = useState<'users' | 'roles'>('users')
  const users = useApi<any[]>('/users')
  const roles = useApi<{ roles: Record<string, string[]> }>('/users/roles')
  const [edit, setEdit] = useState<any | null>(null)
  return (
    <div>
      <PageHeader title="User Management" subtitle="Accounts, roles and permissions (RBAC with module:verb permissions). Password policy: 12 characters minimum and three character classes; MFA with TOTP; lockout after repeated failures."
        actions={can('users:admin') && <button className="btn-primary" onClick={() => setEdit({})}><Plus size={14} />New user</button>} />
      <Tabs value={tab} onChange={setTab} tabs={[{ key: 'users', label: 'Users' }, { key: 'roles', label: 'Roles and permissions' }]} />
      <ErrorBox error={users.error || roles.error} />
      {tab === 'users' && (
        <Panel bodyClass="p-0">
          {!users.data?.length ? <Empty /> : (
            <table className="tbl"><thead><tr><th>User</th><th>Email</th><th>Role</th><th>Extra permissions</th><th>MFA</th><th>Status</th><th>Last login</th><th /></tr></thead><tbody>{users.data.map((u) => (
              <tr key={u.id}><td>{u.username} {u.auth_source !== 'local' && <Badge tone="cyan" title="Signs in through the identity provider, which sets the role">SSO</Badge>}<div className="text-[11px] text-graphite-400">{u.full_name}</div></td><td className="text-[12px]">{u.email}</td><td><Badge tone="blue">{u.role}</Badge></td>
                <td className="mono text-[10.5px]">{u.extra_permissions.join(', ')}</td><td>{u.auth_source !== 'local' ? <Badge title="Enforced by the identity provider">at IdP</Badge> : u.mfa_enabled ? <Badge tone="green">on</Badge> : <Badge tone="orange">off</Badge>}</td>
                <td>{u.is_active ? (u.locked_until && new Date(u.locked_until + 'Z') > new Date() ? <Badge tone="red">locked</Badge> : <Status s="active" />) : <Badge>disabled</Badge>}{u.must_change_password && <Badge tone="orange">must change password</Badge>}</td>
                <td className="text-[11.5px] text-graphite-400">{ago(u.last_login) || 'never'}</td>
                <td>{can('users:admin') && u.id !== me?.id && <button className="btn-ghost" onClick={() => setEdit(u)}>Edit</button>}</td></tr>
            ))}</tbody></table>
          )}
        </Panel>
      )}
      {tab === 'roles' && roles.data && <RoleMatrix roles={roles.data.roles} />}
      <UserForm user={edit} roles={Object.keys(roles.data?.roles ?? {})} onClose={() => setEdit(null)} onDone={() => { setEdit(null); users.reload() }} />
    </div>
  )
}

function RoleMatrix({ roles }: { roles: Record<string, string[]> }) {
  const modules = Array.from(new Set(Object.values(roles).flat().map((p) => p.split(':')[0]))).sort()
  const verbs = ['read', 'write', 'execute', 'approve', 'admin']
  const names = Object.keys(roles)
  return (
    <Panel bodyClass="p-0 overflow-auto">
      <table className="tbl"><thead><tr><th>Module</th>{names.map((r) => <th key={r}>{r}</th>)}</tr></thead><tbody>{modules.map((m) => (
        <tr key={m}><td className="mono text-[12px]">{m}</td>{names.map((r) => {
          const has = verbs.filter((v) => roles[r].includes(`${m}:${v}`))
          return <td key={r} className="text-[10.5px]">{has.length === verbs.length ? <Badge tone="green">all</Badge> : has.map((v) => <span key={v} className="mr-1 text-graphite-200">{v}</span>)}</td>
        })}</tr>
      ))}</tbody></table>
    </Panel>
  )
}

function UserForm({ user, roles, onClose, onDone }: { user: any; roles: string[]; onClose: () => void; onDone: () => void }) {
  const isNew = user && !user.id
  const [f, setF] = useState<any>({})
  const key = user?.id ?? 'new'
  const [k, setK] = useState<any>(null)
  if (user && k !== key) { setK(key); setF({ username: '', email: '', full_name: user.full_name ?? '', role: user.role ?? 'analyst', password: '', extra: (user.extra_permissions ?? []).join(', '), is_active: user.is_active ?? true, reset_password: '' }) }
  const a = useAction(() => isNew
    ? api.post('/users', { username: f.username, email: f.email, full_name: f.full_name, role: f.role, password: f.password, extra_permissions: splitList(f.extra) })
    : api.patch(`/users/${user.id}`, { full_name: f.full_name, role: f.role, is_active: f.is_active, extra_permissions: splitList(f.extra), ...(f.reset_password ? { reset_password: f.reset_password } : {}) }))
  const sso = user?.auth_source !== undefined && user?.auth_source !== 'local'
  const set = (n: string) => (e: any) => setF({ ...f, [n]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })
  return (
    <Modal open={!!user} onClose={onClose} title={isNew ? 'New user' : `Edit ${user?.username}`}>
      <div className="grid grid-cols-2 gap-3">
        {isNew && <><Field label="Username"><input className="input" value={f.username} onChange={set('username')} /></Field><Field label="Email"><input className="input" value={f.email} onChange={set('email')} /></Field></>}
        <Field label="Full name"><input className="input" value={f.full_name} onChange={set('full_name')} /></Field>
        <Field label="Role"><select className="input" value={f.role} onChange={set('role')} disabled={sso}>{roles.map((r) => <option key={r}>{r}</option>)}</select></Field>
        <Field label="Extra permissions (module:verb, comma separated)" className="col-span-2"><input className="input mono" value={f.extra} onChange={set('extra')} /></Field>
        {isNew ? <Field label="Initial password" className="col-span-2"><input className="input" type="password" autoComplete="new-password" value={f.password} onChange={set('password')} /></Field>
          : <>{sso ? <div className="text-[12px] text-graphite-300 mt-5">Single sign-on account: the identity provider sets its role and handles its password.</div>
            : <Field label="Reset password (optional)"><input className="input" type="password" autoComplete="new-password" value={f.reset_password} onChange={set('reset_password')} /></Field>}
            <label className="flex items-center gap-2 text-[12.5px] mt-5"><input type="checkbox" checked={f.is_active} onChange={set('is_active')} />active</label></>}
      </div>
      <div className="mt-3"><Note>A reset password forces a change at next login. Disabling a user revokes their sessions.</Note></div>
      <div className="mt-3"><ErrorBox error={a.error} /></div>
      <div className="flex justify-end mt-3"><Busy busy={a.busy} className="btn-primary" onClick={async () => { if (await a.run()) onDone() }}>Save</Busy></div>
    </Modal>
  )
}
