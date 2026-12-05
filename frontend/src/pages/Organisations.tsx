import { Plus } from 'lucide-react'
import { useState } from 'react'
import { Badge, Busy, Confirm, Empty, ErrorBox, Field, Modal, Note, PageHeader, Panel } from '../components/ui'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { ago, num } from '../lib/format'
import { useAction, useApi } from '../lib/hooks'

type Tenant = { id: number; slug: string; name: string; is_active: boolean; platform: boolean; created_at: string; created_by: string; users: number; events: number; alerts: number }
type Created = Tenant & { administrator: { username: string; initial_password: string } }

export default function Organisations() {
  const { me } = useAuth()
  const list = useApi<Tenant[]>(me?.tenant?.platform ? '/tenants' : null)
  const [open, setOpen] = useState(false)
  const [created, setCreated] = useState<Created | null>(null)
  const toggle = useAction((t: Tenant) => api.patch(`/tenants/${t.id}`, { is_active: !t.is_active }))
  if (!me?.tenant?.platform) return <div><PageHeader title="Organisations" /><Note tone="orange">Only administrators of the platform organisation manage organisations.</Note></div>
  return (
    <div>
      <PageHeader title="Organisations" subtitle="Each organisation has its own users, data, connectors, settings and kill switch. Records of one organisation are never visible to another. User names and e-mail addresses are unique across organisations."
        actions={<button className="btn-primary" onClick={() => setOpen(true)}><Plus size={14} />New organisation</button>} />
      <ErrorBox error={list.error || toggle.error} />
      <Panel bodyClass="p-0">
        {!list.data?.length ? <Empty /> : (
          <table className="tbl"><thead><tr><th>Organisation</th><th>Identifier</th><th>Users</th><th>Events</th><th>Alerts</th><th>Status</th><th>Created</th><th /></tr></thead><tbody>{list.data.map((t) => (
            <tr key={t.id}>
              <td>{t.name} {t.platform && <Badge tone="cyan" title="Its administrators manage the organisations">platform</Badge>}</td>
              <td className="mono text-[12px]">{t.slug}</td>
              <td>{num(t.users)}</td><td>{num(t.events)}</td><td>{num(t.alerts)}</td>
              <td>{t.is_active ? <Badge tone="green">active</Badge> : <Badge tone="orange">disabled</Badge>}</td>
              <td className="text-[11.5px] text-graphite-400">{ago(t.created_at)} by {t.created_by}</td>
              <td>{!t.platform && <Confirm text={t.is_active ? `Disable ${t.name}? Its users are signed out at once and cannot sign in until it is enabled again. Its data is kept.` : `Enable ${t.name} again?`}
                onConfirm={async () => { if (await toggle.run(t)) list.reload() }}>{t.is_active ? 'Disable' : 'Enable'}</Confirm>}</td>
            </tr>
          ))}</tbody></table>
        )}
      </Panel>
      <NewOrganisation open={open} onClose={() => setOpen(false)} onDone={(c) => { setOpen(false); setCreated(c); list.reload() }} />
      <Modal open={!!created} onClose={() => setCreated(null)} title={`${created?.name ?? ''} created`}>
        <Note tone="orange">Shown once. Give this one-time password to the organisation's administrator through a separate channel: it must be changed at first sign-in.</Note>
        <div className="mt-3 grid grid-cols-[140px_1fr] gap-2 text-[12.5px]">
          <div className="text-graphite-400">Administrator</div><div className="mono">{created?.administrator.username}</div>
          <div className="text-graphite-400">One-time password</div><div className="mono select-all">{created?.administrator.initial_password}</div>
        </div>
      </Modal>
    </div>
  )
}

function NewOrganisation({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (c: Created) => void }) {
  const empty = { name: '', slug: '', admin_username: '', admin_email: '', admin_full_name: '' }
  const [f, setF] = useState(empty)
  const a = useAction(() => api.post<Created>('/tenants', f))
  const set = (n: keyof typeof empty) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [n]: e.target.value })
  return (
    <Modal open={open} onClose={onClose} title="New organisation">
      <div className="grid grid-cols-2 gap-3">
        <Field label="Name"><input className="input" value={f.name} onChange={set('name')} /></Field>
        <Field label="Identifier (lower case, digits, hyphens)"><input className="input mono" value={f.slug} onChange={set('slug')} /></Field>
        <Field label="Administrator user name"><input className="input" value={f.admin_username} onChange={set('admin_username')} /></Field>
        <Field label="Administrator e-mail"><input className="input" value={f.admin_email} onChange={set('admin_email')} /></Field>
        <Field label="Administrator full name" className="col-span-2"><input className="input" value={f.admin_full_name} onChange={set('admin_full_name')} /></Field>
      </div>
      <div className="mt-3"><Note>The organisation starts with the bundled detection rules and workflows, no connector and no data.</Note></div>
      <div className="mt-3"><ErrorBox error={a.error} /></div>
      <div className="flex justify-end mt-3"><Busy busy={a.busy} className="btn-primary" onClick={async () => { const r = await a.run(); if (r) { setF(empty); onDone(r) } }}>Create</Busy></div>
    </Modal>
  )
}
