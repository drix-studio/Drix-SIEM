import { RotateCwIcon, ShieldIcon, Trash2Icon, UserPlusIcon } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { type AdminOverview, type AdminUser, type Permission, api, errorText } from '@/lib/api'
import { full } from '@/lib/format'
import { useRequest } from '@/lib/use-request'
import { cn } from '@/lib/utils'

type PermCatalog = AdminOverview['permissions']

const SHORT: Record<Permission, string> = {
  view_events: 'Events',
  view_alerts: 'Alerts',
  handle_alerts: 'Handle alerts',
  view_devices: 'Devices',
  manage_devices: 'Manage devices',
  view_audit: 'Audit log',
  manage_users: 'Users',
  manage_settings: 'Settings',
}
const ELEVATED: Permission[] = ['manage_users', 'manage_settings', 'manage_devices']
const GROUPS: { title: string; names: Permission[] }[] = [
  { title: 'Monitoring', names: ['view_events', 'view_alerts', 'handle_alerts'] },
  { title: 'Infrastructure', names: ['view_devices', 'manage_devices'] },
  { title: 'Administration', names: ['view_audit', 'manage_users', 'manage_settings'] },
]

const sameSet = (a: Permission[], b: Permission[]) => a.length === b.length && a.every((p) => b.includes(p))
const initials = (name: string) => name.replace(/[^a-z0-9]/gi, '').slice(0, 2).toUpperCase() || '?'

function grouped(all: PermCatalog) {
  const known = GROUPS.flatMap((g) => g.names)
  return [
    ...GROUPS.map((g) => ({ title: g.title, names: g.names.filter((n) => all.some((p) => p.name === n)) })),
    { title: 'Other', names: all.map((p) => p.name).filter((n) => !known.includes(n)) },
  ].filter((g) => g.names.length > 0)
}

export default function UsersPage() {
  const [query, setQuery] = useState(() => new URLSearchParams())
  const reload = () => setQuery(new URLSearchParams())
  const { data, error, loading } = useRequest(api.admin, query)
  const [picked, setPicked] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)

  const users = data?.users ?? []
  const current = users.find((u) => u.username === picked) ?? users[0] ?? null

  return (
    <>
      <PageHeader title="Users & permissions">
        <Button variant="outline" size="icon" aria-label="Refresh" disabled={loading} onClick={reload}>
          <RotateCwIcon aria-hidden className={loading ? 'animate-spin' : ''} />
        </Button>
      </PageHeader>

      {error ? (
        <ErrorState message={error} onRetry={reload} />
      ) : !data ? (
        <RowsSkeleton rows={6} />
      ) : (
        <div className="grid items-start gap-5 lg:grid-cols-[19rem_minmax(0,1fr)]">
          {/* master: the account list */}
          <Panel className="overflow-hidden">
            <div className="flex h-11 items-center justify-between gap-2 border-b px-3">
              <span className="text-xs text-muted-foreground">
                {users.length} {users.length === 1 ? 'account' : 'accounts'}
              </span>
              <Button size="sm" className="h-7" onClick={() => setAdding(true)}>
                <UserPlusIcon aria-hidden /> Add
              </Button>
            </div>
            <ul className="max-h-[70vh] overflow-y-auto">
              {users.map((u) => {
                const active = current?.username === u.username
                const admin = u.permissions.includes('manage_users')
                return (
                  <li key={u.username}>
                    <button
                      type="button"
                      onClick={() => setPicked(u.username)}
                      className={cn(
                        'flex w-full items-center gap-3 border-l-2 px-3.5 py-3 text-left transition-colors',
                        active ? 'border-[var(--accent-strong)] bg-muted/60' : 'border-transparent hover:bg-muted/40',
                      )}
                    >
                      <span
                        aria-hidden
                        className="grid size-8 shrink-0 place-items-center rounded-full bg-[color:var(--bar)] font-mono text-[11px] font-semibold"
                      >
                        {initials(u.username)}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-1.5">
                          <span className="truncate text-sm font-medium">{u.username}</span>
                          {u.you && <span className="text-[11px] text-muted-foreground">you</span>}
                        </span>
                        <span className="block truncate text-[11px] text-muted-foreground">
                          {u.permissions.length === 0 ? 'No access' : `${u.permissions.length} permissions`}
                        </span>
                      </span>
                      {admin && <ShieldIcon aria-hidden className="size-3.5 shrink-0 text-muted-foreground" />}
                    </button>
                  </li>
                )
              })}
            </ul>
          </Panel>

          {/* detail: the selected account */}
          {current ? (
            <AccountDetail key={current.username} user={current} data={data} onChange={reload} />
          ) : (
            <Panel className="p-10">
              <EmptyState icon={UserPlusIcon} title="No accounts yet">
                Add the first account to get started.
              </EmptyState>
            </Panel>
          )}
        </div>
      )}
      <AddUser open={adding} onOpenChange={setAdding} data={data ?? { users: [], roles: [], permissions: [] }} onDone={reload} />
    </>
  )
}

function PermissionList({
  all,
  value,
  onToggle,
  disabled,
}: {
  all: PermCatalog
  value: Permission[]
  onToggle: (p: Permission) => void
  disabled?: boolean
}) {
  const label = (name: Permission) => all.find((p) => p.name === name)?.label ?? name
  return (
    <div className="grid gap-6">
      {grouped(all).map((g) => (
        <div key={g.title} className="grid gap-2">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">{g.title}</div>
          <div className="overflow-hidden rounded-lg border">
            {g.names.map((name, i) => {
              const on = value.includes(name)
              return (
                <label
                  key={name}
                  className={cn(
                    'flex cursor-pointer items-center gap-3 px-3.5 py-3',
                    i > 0 && 'border-t',
                    on ? 'bg-[color:var(--accent-strong)]/5' : 'bg-card',
                    disabled && 'cursor-not-allowed opacity-70',
                  )}
                >
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1.5 text-xs font-medium">
                      {SHORT[name]}
                      {ELEVATED.includes(name) && <ShieldIcon aria-hidden className="size-3 text-muted-foreground" />}
                    </span>
                    <span className="block text-[11px] text-muted-foreground">{label(name)}</span>
                  </span>
                  <input
                    type="checkbox"
                    disabled={disabled}
                    className="size-4 shrink-0 rounded border-input accent-[var(--accent-strong)]"
                    checked={on}
                    onChange={() => onToggle(name)}
                  />
                </label>
              )
            })}
          </div>
        </div>
      ))}
    </div>
  )
}

function AccountDetail({ user, data, onChange }: { user: AdminUser; data: AdminOverview; onChange: () => void }) {
  const [perms, setPerms] = useState<Permission[]>(user.permissions)
  const [busy, setBusy] = useState(false)
  const [confirmDel, setConfirmDel] = useState(false)
  const [delBusy, setDelBusy] = useState(false)
  const toggle = (p: Permission) => setPerms((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]))
  const dirty = !sameSet(perms, user.permissions)

  const save = async () => {
    setBusy(true)
    try {
      await api.setUserPermissions(user.username, perms)
      toast.success(`Saved ${user.username}'s permissions`)
      onChange()
    } catch (e) {
      toast.error(errorText(e))
    } finally {
      setBusy(false)
    }
  }
  const remove = async () => {
    setDelBusy(true)
    try {
      await api.deleteUser(user.username)
      toast.success(`${user.username} deleted`)
      setConfirmDel(false)
      onChange()
    } catch (e) {
      toast.error(errorText(e))
    } finally {
      setDelBusy(false)
    }
  }

  return (
    <Panel className="p-0">
      <div className="flex flex-wrap items-center gap-4 border-b p-5">
        <span
          aria-hidden
          className="grid size-11 shrink-0 place-items-center rounded-full bg-[color:var(--bar)] font-mono text-sm font-semibold"
        >
          {initials(user.username)}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <h2 className="truncate text-base font-semibold">{user.username}</h2>
            {user.you && <Badge variant="secondary">you</Badge>}
          </div>
          <p className="text-xs text-muted-foreground">Added {full(user.created_at)}</p>
        </div>
        <Button variant="ghost" size="sm" className="text-destructive" disabled={user.you} onClick={() => setConfirmDel(true)}>
          <Trash2Icon aria-hidden /> Delete
        </Button>
      </div>
      <ConfirmDialog
        open={confirmDel}
        onOpenChange={setConfirmDel}
        title={`Delete ${user.username}?`}
        description="This permanently removes the account and ends all its sessions. This cannot be undone."
        confirmLabel="Delete account"
        destructive
        busy={delBusy}
        onConfirm={remove}
      />

      <div className="p-5">
        <h3 className="mb-4 text-sm font-medium">Permissions</h3>

        {user.you && (
          <p className="mb-4 rounded-md border border-dashed px-3 py-2.5 text-xs text-muted-foreground">
            You can't change your own permissions. Ask another administrator.
          </p>
        )}

        <PermissionList all={data.permissions} value={perms} onToggle={toggle} disabled={user.you} />

        {!user.you && (
          <div className="mt-5 flex items-center gap-2">
            <Button size="sm" disabled={busy || !dirty} onClick={save}>
              {busy ? 'Saving…' : 'Save changes'}
            </Button>
            <Button size="sm" variant="ghost" disabled={busy || !dirty} onClick={() => setPerms(user.permissions)}>
              Reset
            </Button>
            <span className="ml-auto text-xs text-muted-foreground">
              {perms.length} of {data.permissions.length} selected
            </span>
          </div>
        )}
      </div>
    </Panel>
  )
}

function AddUser({
  open,
  onOpenChange,
  data,
  onDone,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  data: AdminOverview
  onDone: () => void
}) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [perms, setPerms] = useState<Permission[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const toggle = (p: Permission) => setPerms((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]))
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api.createUser(username.trim(), password, perms)
      toast.success(`Account ${username.trim()} created`)
      setUsername('')
      setPassword('')
      setPerms([])
      onOpenChange(false)
      onDone()
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[88vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Add an account</DialogTitle>
          <DialogDescription>They sign in with this username and password, and can change it later.</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="grid gap-5">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="new-username">Username</FieldLabel>
              <Input id="new-username" value={username} autoCapitalize="none" autoComplete="off" onChange={(e) => setUsername(e.target.value)} required />
            </Field>
            <Field>
              <FieldLabel htmlFor="new-password">Password</FieldLabel>
              <Input id="new-password" type="password" value={password} autoComplete="new-password" onChange={(e) => setPassword(e.target.value)} required />
              <p className="text-xs text-muted-foreground">At least 12 characters.</p>
            </Field>
          </div>
          <div className="grid gap-3">
            <FieldLabel>Permissions</FieldLabel>
            <PermissionList all={data.permissions} value={perms} onToggle={toggle} />
          </div>
          <FieldError errors={error ? [{ message: error }] : []} />
          <DialogFooter>
            <Button type="submit" disabled={busy}>
              {busy ? 'Creating…' : 'Create account'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
