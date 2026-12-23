import { ChevronDownIcon, ClipboardListIcon, RotateCwIcon, UserIcon } from 'lucide-react'
import { type FormEvent, useMemo, useState } from 'react'
import { DataTable } from '@/components/data-table'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { api, type AuditEntry } from '@/lib/api'
import { day, zone } from '@/lib/format'
import { navigate, useSearch } from '@/lib/router'
import { useOlder } from '@/lib/use-older'
import { useRequest } from '@/lib/use-request'
import { AUDIT_COLUMNS } from './audit-columns'
import { AuditDetails } from './audit-details'
import { ACTIONS, actionName } from './describe'

export default function AuditPage() {
  const search = useSearch()
  const [current, setCurrent] = useState(() => ({ search, query: auditQuery(search) }))
  const { query } = current
  const [selected, setSelected] = useState<AuditEntry | null>(null)
  // A new query object, even with the same content, makes the page load again.
  const refresh = () => {
    setSelected(null)
    setCurrent({ search, query: auditQuery(search) })
  }
  if (current.search !== search) refresh()
  const { data, error, loading } = useRequest(api.audit, query)
  const older = useOlder(query, data?.next_before ?? null, fetchOlder)
  const entries = useMemo(() => [...(data?.entries ?? []), ...older.rows], [data, older.rows])

  const user = query.get('user') ?? ''
  const action = query.get('action') ?? ''
  const filter = (change: { user?: string; action?: string }) => {
    const params = new URLSearchParams()
    for (const [name, value] of Object.entries({ user, action, ...change })) if (value) params.set(name, value)
    navigate(params.size > 0 ? `/audit?${params}` : '/audit')
  }
  return (
    <>
      <PageHeader title="Audit log">
        <div className="flex flex-wrap items-center gap-2">
          <UserFilter key={user} value={user} onChange={(user) => filter({ user })} />
          <ActionFilter value={action} onChange={(action) => filter({ action })} />
          <Button variant="outline" size="icon" aria-label="Refresh" disabled={loading} onClick={refresh}>
            <RotateCwIcon aria-hidden className={loading ? 'animate-spin' : ''} />
          </Button>
        </div>
      </PageHeader>
      <p className="text-muted-foreground">
        Every login, search and account change, by everyone. Entries cannot be edited or deleted here. Times in {zone}.
      </p>
      {error ? (
        <ErrorState message={error} onRetry={refresh} />
      ) : (
        <Panel className={`transition-opacity ${loading && data ? 'opacity-60' : ''}`}>
          {!data && <RowsSkeleton rows={14} />}
          {entries.length > 0 && (
            <DataTable
              label="Audit log, newest first"
              columns={AUDIT_COLUMNS}
              rows={entries}
              rowId={entryId}
              selected={selected ? entryId(selected) : undefined}
              onOpen={setSelected}
              groupBy={entryDay}
            />
          )}
          {data && entries.length === 0 && (
            <EmptyState
              icon={ClipboardListIcon}
              title="No matching entries"
              action={
                <Button variant="outline" onClick={() => navigate('/audit')}>
                  Clear filters
                </Button>
              }
            >
              Nothing was recorded for this user and action.
            </EmptyState>
          )}
          {(older.hasMore || older.error) && (
            <div className="border-t p-2">
              {older.error && <p className="px-2 pb-2 text-destructive">{older.error}</p>}
              <Button variant="ghost" className="w-full" disabled={older.busy || loading} onClick={older.load}>
                {older.busy ? 'Loading…' : 'Load older entries'}
              </Button>
            </div>
          )}
        </Panel>
      )}
      <AuditDetails entries={entries} entry={selected} onChange={setSelected} />
    </>
  )
}

function auditQuery(search: string): URLSearchParams {
  const url = new URLSearchParams(search)
  const query = new URLSearchParams()
  for (const name of ['user', 'action']) {
    const value = url.get(name)
    if (value) query.set(name, value)
  }
  return query
}

const entryId = (entry: AuditEntry) => String(entry.id)
const entryDay = (entry: AuditEntry) => day(entry.at)

async function fetchOlder(query: URLSearchParams, before: number) {
  const params = new URLSearchParams(query)
  params.set('before', String(before))
  const page = await api.audit(params)
  return { rows: page.entries, next: page.next_before }
}

function UserFilter({ value, onChange }: { value: string; onChange: (user: string) => void }) {
  const [text, setText] = useState(value)
  const submit = (event: FormEvent) => {
    event.preventDefault()
    onChange(text.trim())
  }
  return (
    <form onSubmit={submit} role="search">
      <InputGroup className="w-40 bg-card">
        <InputGroupAddon>
          <UserIcon aria-hidden />
        </InputGroupAddon>
        <InputGroupInput
          type="search"
          aria-label="User"
          placeholder="Any user"
          autoCapitalize="none"
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            // The browser's own clear button does not submit the form.
            if (e.target.value === '' && value) onChange('')
          }}
        />
      </InputGroup>
    </form>
  )
}

function ActionFilter({ value, onChange }: { value: string; onChange: (action: string) => void }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline">
          {value ? actionName(value) : 'Any action'}
          <ChevronDownIcon aria-hidden className="text-muted-foreground" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-52">
        <DropdownMenuRadioGroup value={value} onValueChange={onChange}>
          <DropdownMenuRadioItem value="">Any action</DropdownMenuRadioItem>
          <DropdownMenuSeparator />
          {Object.entries(ACTIONS).map(([action, name]) => (
            <DropdownMenuRadioItem key={action} value={action}>
              {name}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
