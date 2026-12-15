import { ExternalLinkIcon, ListIcon } from 'lucide-react'
import { type FormEvent, type ReactNode, useState } from 'react'
import { toast } from 'sonner'
import { SeverityLabel } from '@/components/severity'
import { ErrorState, RowsSkeleton } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { Textarea } from '@/components/ui/textarea'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { ALERT_STATUSES, type AlertDetail, type AlertStatus, api, errorText } from '@/lib/api'
import { full, number } from '@/lib/format'
import { link } from '@/lib/router'
import { useCan } from '@/lib/auth'
import { useRequest } from '@/lib/use-request'
import { alertEventsUrl, entityName, STATUS_NAMES, utcTime } from './describe'

const fetchAlert = (query: URLSearchParams, signal: AbortSignal) => api.alert(query.get('id') ?? '', signal)

interface Props {
  id: string | null
  onClose: () => void
  /** After a status change or note, so the list can catch up. */
  onChanged: () => void
}

export function AlertDetails({ id, onClose, onChanged }: Props) {
  const [query, setQuery] = useState<URLSearchParams | null>(null)
  if ((query?.get('id') ?? null) !== id) setQuery(id ? new URLSearchParams({ id }) : null)
  const { data, error, loading } = useRequest(fetchAlert, query)
  // The answer to a change replaces what was loaded, without asking again.
  const [changed, setChanged] = useState<AlertDetail | null>(null)
  const detail = changed?.alert.alert_id === id ? changed : data?.alert.alert_id === id ? data : null

  async function save(change: { status?: AlertStatus; note?: string }) {
    if (!id) return false
    try {
      setChanged(await api.changeAlert(id, change))
      onChanged()
      return true
    } catch (cause) {
      toast.error('Could not save', { description: errorText(cause) })
      return false
    }
  }
  return (
    <Sheet modal={false} open={id !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent
        className="gap-0 outline-none data-[side=right]:w-full data-[side=right]:sm:max-w-lg"
        onOpenAutoFocus={(e) => {
          e.preventDefault()
          if (e.target instanceof HTMLElement) e.target.focus()
        }}
        onInteractOutside={(e) => {
          if (e.target instanceof Element && e.target.closest('tr[data-row]')) e.preventDefault()
        }}
      >
        {detail ? (
          <Content key={detail.alert.alert_id} detail={detail} onSave={save} />
        ) : (
          <>
            <SheetHeader className="border-b p-4">
              <SheetTitle>Alert</SheetTitle>
              <SheetDescription className="sr-only">Details of the alert</SheetDescription>
            </SheetHeader>
            <div className="p-4">{error ? <ErrorState message={error} /> : loading && <RowsSkeleton rows={6} />}</div>
          </>
        )}
      </SheetContent>
    </Sheet>
  )
}

function Content({
  detail,
  onSave,
}: {
  detail: AlertDetail
  onSave: (change: { status?: AlertStatus; note?: string }) => Promise<boolean>
}) {
  const { alert, activity } = detail
  const canHandle = useCan()('handle_alerts')
  const [note, setNote] = useState('')
  const [saving, setSaving] = useState(false)
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (!note.trim()) return
    setSaving(true)
    if (await onSave({ note })) setNote('')
    setSaving(false)
  }
  const quiet = alert.rule_id === 'device-quiet'
  const facts: [string, ReactNode][] = [
    ['Severity', <SeverityLabel key="severity" severity={alert.severity} />],
    ...Object.entries(alert.entity).map(([name, value]): [string, ReactNode] => [
      entityName(name),
      name === 'since' ? full(utcTime(value)) : <span className="font-mono wrap-anywhere">{value}</span>,
    ]),
    // A quiet device has no events of its own; "quiet since" says it all.
    ...(quiet
      ? []
      : [['First event', full(alert.first_seen)] as [string, ReactNode], ['Last event', full(alert.last_seen)] as [string, ReactNode]]),
    ...(alert.hits > 0 ? [['Events', number(alert.hits)] as [string, ReactNode]] : []),
    [
      'MITRE ATT&CK',
      alert.mitre.length > 0 && (
        <span className="flex flex-wrap gap-x-3">
          {alert.mitre.map((technique) => (
            <a
              key={technique}
              href={`https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`}
              target="_blank"
              rel="noreferrer noopener"
              className="value-link inline-flex items-center gap-1 rounded-sm font-mono"
            >
              {technique}
              <ExternalLinkIcon aria-hidden className="size-3" />
              <span className="sr-only">(opens MITRE ATT&CK)</span>
            </a>
          ))}
        </span>
      ),
    ],
  ]
  return (
    <>
      <SheetHeader className="shrink-0 gap-1 border-b p-4">
        <SheetTitle className="break-words">{alert.rule_name}</SheetTitle>
        <SheetDescription className="break-words">{alert.summary}</SheetDescription>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {canHandle ? (
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              aria-label="Status"
              className="max-w-full flex-wrap"
              value={alert.status}
              onValueChange={(value) => value && value !== alert.status && onSave({ status: value as AlertStatus })}
            >
              {ALERT_STATUSES.map((status) => (
                <ToggleGroupItem key={status} value={status} className="px-2.5">
                  {STATUS_NAMES[status]}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          ) : (
            <span className="text-xs text-muted-foreground">
              Status: <span className="font-medium text-foreground">{STATUS_NAMES[alert.status]}</span>
            </span>
          )}
        </div>
      </SheetHeader>
      <div className="min-h-0 flex-1 divide-y overflow-y-auto text-xs">
        <section className="grid gap-3 p-4">
          {/* Alerts stored before rules were joined into one paragraph still have line breaks. */}
          <p className="text-sm leading-6">{alert.description.replace(/\s+/g, ' ')}</p>
          <div>
            <Button asChild variant="outline" size="sm">
              <a {...link(alertEventsUrl(alert))}>
                <ListIcon aria-hidden /> {quiet ? 'Show its last events' : 'Show the events'}
              </a>
            </Button>
          </div>
        </section>
        <section className="p-4">
          <dl className="grid grid-cols-[8rem_minmax(0,1fr)] gap-x-4 gap-y-2">
            {facts
              .filter(([, value]) => value !== false && value !== null && value !== '')
              .map(([label, value]) => (
                <div key={label} className="col-span-2 grid grid-cols-subgrid">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="break-words">{value}</dd>
                </div>
              ))}
          </dl>
        </section>
        <section className="grid gap-3 p-4">
          <h3 className="text-sm font-medium">Notes and history</h3>
          {activity.length === 0 && <p className="text-muted-foreground">Nobody has looked at this alert yet.</p>}
          <ol className="grid gap-3">
            {activity.map((entry, i) => (
              <li key={i} className="grid gap-0.5">
                <p>
                  <span className="font-medium">{entry.username}</span>{' '}
                  <span className="text-muted-foreground">
                    {entry.status ? `set the status to ${STATUS_NAMES[entry.status].toLowerCase()}` : 'wrote'} · {full(entry.at)}
                  </span>
                </p>
                {entry.note && <p className="leading-5 whitespace-pre-wrap wrap-anywhere">{entry.note}</p>}
              </li>
            ))}
          </ol>
          {canHandle && (
          <form onSubmit={submit} className="grid gap-2">
            <label htmlFor="alert-note" className="sr-only">
              Note
            </label>
            <Textarea
              id="alert-note"
              value={note}
              maxLength={4000}
              placeholder="What did you find, or what did you do?"
              className="min-h-20 bg-card text-xs"
              onChange={(e) => setNote(e.target.value)}
            />
            <div>
              <Button type="submit" size="sm" disabled={saving || !note.trim()}>
                {saving ? 'Saving…' : 'Add note'}
              </Button>
            </div>
          </form>
          )}
        </section>
      </div>
    </>
  )
}
