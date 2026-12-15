import { PlusIcon, RotateCwIcon, Trash2Icon } from 'lucide-react'
import { type FormEvent, useState } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { ErrorState, RowsSkeleton } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { type AdminOverview, type AdminRole, type Permission, api, errorText } from '@/lib/api'
import { full } from '@/lib/format'
import { useRequest } from '@/lib/use-request'

export default function UsersPage() {
  const [query, setQuery] = useState(() => new URLSearchParams())
  const reload = () => setQuery(new URLSearchParams())
  const { data, error, loading } = useRequest(api.admin, query)
  return (
    <>
      <PageHeader title="Users & roles">
        <Button variant="outline" size="icon" aria-label="Refresh" disabled={loading} onClick={reload}>
          <RotateCwIcon aria-hidden className={loading ? 'animate-spin' : ''} />
        </Button>
      </PageHeader>
      <p className="text-muted-foreground">
        Each account has one role; a role is a set of permissions. Changes take effect on the person's next request.
      </p>
      {error ? (
        <ErrorState message={error} onRetry={reload} />
      ) : !data ? (
        <RowsSkeleton rows={6} />
      ) : (
        <div className="grid max-w-4xl gap-8">
          <Users data={data} onChange={reload} />
          <Roles data={data} onChange={reload} />
        </div>
      )}
    </>
  )
}

function Users({ data, onChange }: { data: AdminOverview; onChange: () => void }) {
  const [adding, setAdding] = useState(false)
  const act = async (run: Promise<unknown>, ok: string) => {
    try {
      await run
      toast.success(ok)
      onChange()
    } catch (e) {
      toast.error(errorText(e))
    }
  }
  return (
    <section className="grid gap-3">
      <div className="flex items-center justify-between">
        <h2 className="font-medium">Accounts</h2>
        <Button size="sm" onClick={() => setAdding(true)}>
          <PlusIcon aria-hidden /> Add account
        </Button>
      </div>
      <Panel>
        <ul className="divide-y text-xs">
          {data.users.map((u) => (
            <li key={u.username} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1">
                <span className="font-medium">{u.username}</span>
                {u.you && <span className="ml-2 text-muted-foreground">(you)</span>}
                <span className="block text-muted-foreground">Added {full(u.created_at)}</span>
              </div>
              {/* You cannot change your own role or delete yourself — the API refuses it too. */}
              <RolePicker
                value={u.role}
                roles={data.roles}
                disabled={u.you}
                onChange={(role) => act(api.setUserRole(u.username, role), `${u.username} is now ${role}`)}
              />
              <Button
                variant="ghost"
                size="icon"
                aria-label={`Delete ${u.username}`}
                disabled={u.you}
                onClick={() => {
                  if (confirm(`Delete the account ${u.username}? This cannot be undone.`))
                    act(api.deleteUser(u.username), `${u.username} deleted`)
                }}
              >
                <Trash2Icon aria-hidden className="text-muted-foreground" />
              </Button>
            </li>
          ))}
        </ul>
      </Panel>
      <AddUser open={adding} onOpenChange={setAdding} roles={data.roles} onDone={onChange} />
    </section>
  )
}

function RolePicker({
  value,
  roles,
  disabled,
  onChange,
}: {
  value: string
  roles: AdminRole[]
  disabled?: boolean
  onChange: (role: string) => void
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline" size="sm" disabled={disabled} className="w-40 justify-between">
          {value}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuRadioGroup value={value} onValueChange={onChange}>
          {roles.map((r) => (
            <DropdownMenuRadioItem key={r.id} value={r.name}>
              {r.name}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function AddUser({
  open,
  onOpenChange,
  roles,
  onDone,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  roles: AdminRole[]
  onDone: () => void
}) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState(roles[roles.length - 1]?.name ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api.createUser(username.trim(), password, role)
      toast.success(`Account ${username.trim()} created`)
      setUsername('')
      setPassword('')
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
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Add an account</DialogTitle>
          <DialogDescription>They sign in with this username and password; they can change the password later.</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="grid gap-4">
          <Field>
            <FieldLabel htmlFor="new-username">Username</FieldLabel>
            <Input id="new-username" value={username} autoCapitalize="none" autoComplete="off" onChange={(e) => setUsername(e.target.value)} required />
          </Field>
          <Field>
            <FieldLabel htmlFor="new-password">Password</FieldLabel>
            <Input id="new-password" type="password" value={password} autoComplete="new-password" onChange={(e) => setPassword(e.target.value)} required />
            <p className="text-xs text-muted-foreground">At least 12 characters.</p>
          </Field>
          <Field>
            <FieldLabel>Role</FieldLabel>
            <RolePicker value={role} roles={roles} onChange={setRole} />
          </Field>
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

function Roles({ data, onChange }: { data: AdminOverview; onChange: () => void }) {
  const [creating, setCreating] = useState(false)
  return (
    <section className="grid gap-3">
      <div className="flex items-center justify-between">
        <h2 className="font-medium">Roles</h2>
        <Button size="sm" variant="outline" onClick={() => setCreating(true)}>
          <PlusIcon aria-hidden /> Add role
        </Button>
      </div>
      {data.roles.map((role) => (
        <RoleCard key={role.id} role={role} all={data.permissions} onChange={onChange} />
      ))}
      {creating && (
        <RoleEditor
          all={data.permissions}
          onClose={() => setCreating(false)}
          onSave={async (name, perms) => {
            await api.createRole(name, perms)
            setCreating(false)
            onChange()
          }}
        />
      )}
    </section>
  )
}

function RoleCard({ role, all, onChange }: { role: AdminRole; all: AdminOverview['permissions']; onChange: () => void }) {
  const [editing, setEditing] = useState(false)
  if (editing) {
    return (
      <RoleEditor
        role={role}
        all={all}
        onClose={() => setEditing(false)}
        onSave={async (name, perms) => {
          await api.updateRole(role.id, name, perms)
          setEditing(false)
          onChange()
        }}
      />
    )
  }
  const remove = async () => {
    if (!confirm(`Delete the role ${role.name}?`)) return
    try {
      await api.deleteRole(role.id)
      toast.success(`Role ${role.name} deleted`)
      onChange()
    } catch (e) {
      toast.error(errorText(e))
    }
  }
  return (
    <Panel className="p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium">
          {role.name}
          {role.builtin && <span className="ml-2 text-xs font-normal text-muted-foreground">built-in</span>}
        </h3>
        {!role.builtin && (
          <div className="flex gap-1.5">
            <Button size="sm" variant="outline" onClick={() => setEditing(true)}>
              Edit
            </Button>
            <Button size="sm" variant="ghost" className="text-destructive" onClick={remove}>
              Delete
            </Button>
          </div>
        )}
      </div>
      <p className="mt-2 text-xs text-muted-foreground">
        {role.permissions.length === 0
          ? 'No permissions.'
          : all
              .filter((p) => role.permissions.includes(p.name))
              .map((p) => p.label)
              .join(' · ')}
      </p>
    </Panel>
  )
}

function RoleEditor({
  role,
  all,
  onClose,
  onSave,
}: {
  role?: AdminRole
  all: AdminOverview['permissions']
  onClose: () => void
  onSave: (name: string, perms: Permission[]) => Promise<void>
}) {
  const [name, setName] = useState(role?.name ?? '')
  const [perms, setPerms] = useState<Permission[]>(role?.permissions ?? [])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const toggle = (p: Permission) => setPerms((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]))
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await onSave(name.trim(), perms)
    } catch (err) {
      setError(errorText(err))
      setBusy(false)
    }
  }
  return (
    <Panel className="p-4">
      <form onSubmit={submit} className="grid gap-4">
        <Field>
          <FieldLabel htmlFor="role-name">{role ? 'Role name' : 'New role name'}</FieldLabel>
          <Input id="role-name" value={name} className="max-w-xs" onChange={(e) => setName(e.target.value)} required />
        </Field>
        <fieldset className="grid gap-2">
          <legend className="mb-1 text-xs font-medium text-muted-foreground">Permissions</legend>
          {all.map((p) => (
            <label key={p.name} className="flex items-center gap-2.5 text-xs">
              <input
                type="checkbox"
                className="size-4 rounded border-input accent-[var(--accent-strong)]"
                checked={perms.includes(p.name)}
                onChange={() => toggle(p.name)}
              />
              {p.label}
            </label>
          ))}
        </fieldset>
        <FieldError errors={error ? [{ message: error }] : []} />
        <div className="flex gap-2">
          <Button type="submit" size="sm" disabled={busy}>
            {busy ? 'Saving…' : 'Save role'}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Panel>
  )
}
