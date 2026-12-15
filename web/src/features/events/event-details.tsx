import { ChevronDownIcon, ChevronUpIcon, CopyIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { toast } from 'sonner'
import { AddressFacts } from '@/components/address-facts'
import { SeverityLabel } from '@/components/severity'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import type { LogEvent } from '@/lib/api'
import type { Field } from '@/lib/filters'
import { eventMessage, eventName, full, service, words } from '@/lib/format'

interface Props {
  events: LogEvent[]
  event: LogEvent | null
  onChange: (event: LogEvent | null) => void
  /** Searches for one value: the basic move of every investigation. */
  onPivot: (field: Field, value: string) => void
}

/** Opens beside the list without blocking it, so you can keep clicking through rows. */
export function EventDetails({ events, event, onChange, onPivot }: Props) {
  const index = events.findIndex((e) => e.event_id === event?.event_id)
  const newer = events[index - 1]
  const older = index < 0 ? undefined : events[index + 1]
  return (
    <Sheet modal={false} open={event !== null} onOpenChange={(open) => !open && onChange(null)}>
      <SheetContent
        className="gap-0 outline-none data-[side=right]:w-full data-[side=right]:sm:max-w-lg"
        // Focus goes to the panel itself, not to the first value that happens to be a link.
        onOpenAutoFocus={(e) => {
          e.preventDefault()
          if (e.target instanceof HTMLElement) e.target.focus()
        }}
        onInteractOutside={(e) => {
          // A click on another row switches to that event instead of closing.
          if (e.target instanceof Element && e.target.closest('tr[data-row]')) e.preventDefault()
        }}
      >
        {event && (
          <>
            <SheetHeader className="shrink-0 gap-1 border-b p-4">
              <div className="mb-3 flex gap-1.5">
                <Button size="sm" variant="outline" disabled={!newer} onClick={() => newer && onChange(newer)}>
                  <ChevronUpIcon aria-hidden /> Newer
                </Button>
                <Button size="sm" variant="outline" disabled={!older} onClick={() => older && onChange(older)}>
                  <ChevronDownIcon aria-hidden /> Older
                </Button>
              </div>
              <SheetTitle className="break-words">{eventName(event)}</SheetTitle>
              <SheetDescription className="break-words">{eventMessage(event)}</SheetDescription>
            </SheetHeader>
            {/* The key starts each event at the top again. */}
            <Details key={event.event_id} event={event} onPivot={onPivot} />
          </>
        )}
      </SheetContent>
    </Sheet>
  )
}

type Row = [label: string, value: ReactNode]

function Details({ event, onPivot }: { event: LogEvent; onPivot: Props['onPivot'] }) {
  const pivot = (field: Field, value: string | number | null, options: { text?: string; mono?: boolean } = {}) =>
    value === null || value === '' ? null : (
      <button
        type="button"
        title={`Search for ${value}`}
        className={`value-link rounded-sm text-left wrap-anywhere ${options.mono ? 'font-mono' : ''}`}
        onClick={() => onPivot(field, String(value))}
      >
        {options.text ?? value}
      </button>
    )
  const portName = event.dst_port === null ? undefined : service(String(event.dst_port))
  const rows: Row[] = [
    ['Severity', <SeverityLabel key="severity" severity={event.severity} />],
    ['Time', full(event.timestamp)],
    [
      'Source',
      event.src_ip && (
        <>
          {pivot('ip', event.src_ip, { mono: true })}
          <AddressFacts country={event.src_country} lists={event.src_lists} onCountry={(c) => onPivot('country', c)} />
        </>
      ),
    ],
    ['Source port', event.src_port !== null && <span className="font-mono">{event.src_port}</span>],
    [
      'Destination',
      event.dst_ip && (
        <>
          {pivot('ip', event.dst_ip, { mono: true })}
          <AddressFacts country={event.dst_country} lists={event.dst_lists} onCountry={(c) => onPivot('country', c)} />
        </>
      ),
    ],
    [
      'Destination port',
      event.dst_port !== null && (
        <>
          {pivot('port', event.dst_port, { mono: true })} <span className="text-muted-foreground">{portName}</span>
        </>
      ),
    ],
    ['User', pivot('user', event.user)],
    ['Action', event.action && pivot('action', event.action, { text: words(event.action) })],
    ['Outcome', event.outcome !== 'unknown' && words(event.outcome)],
    ['Host', pivot('host', event.host)],
    ['Process', event.process],
    ['Category', pivot('category', event.event_category, { text: words(event.event_category) })],
    ['Event type', event.event_type && pivot('event_type', event.event_type, { text: words(event.event_type) })],
    ['Tags', event.tags.join(', ')],
  ]
  const origin: Row[] = [
    ['Source type', pivot('source_type', event.source_type)],
    ['Received', full(event.ingested_at)],
    ['Delivered by', `${event.sender_ip ?? 'unknown'} over ${event.transport.toUpperCase()}`],
    ['Parsing', words(event.parse_status)],
    ['Event ID', <span key="id" className="font-mono wrap-anywhere">{event.event_id}</span>],
  ]
  const attributes = Object.entries(event.attributes).map(([name, value]): Row => [name, <span key={name} className="font-mono wrap-anywhere">{value}</span>])

  async function copyRaw() {
    try {
      await navigator.clipboard.writeText(event.raw)
      toast.success('Raw log line copied')
    } catch {
      toast.error('The browser did not allow copying')
    }
  }
  return (
    <div className="min-h-0 flex-1 divide-y overflow-y-auto text-xs">
      <Section>
        <Definitions rows={rows} />
      </Section>
      {attributes.length > 0 && (
        <Section title="Other fields">
          <Definitions rows={attributes} mono />
        </Section>
      )}
      <Section
        title="Raw log line"
        action={
          <Button size="xs" variant="ghost" className="text-muted-foreground" onClick={copyRaw}>
            <CopyIcon aria-hidden /> Copy
          </Button>
        }
      >
        <pre className="rounded-md border bg-muted p-3 font-mono leading-5 wrap-anywhere whitespace-pre-wrap">{event.raw}</pre>
      </Section>
      <Section title="Collection">
        <Definitions rows={origin} />
      </Section>
    </div>
  )
}

function Section({ title, action, children }: { title?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="p-4">
      {title && (
        <div className="mb-2 flex h-6 items-center justify-between">
          <h3 className="text-sm font-medium">{title}</h3>
          {action}
        </div>
      )}
      {children}
    </section>
  )
}

function Definitions({ rows, mono = false }: { rows: Row[]; mono?: boolean }) {
  return (
    <dl className={`grid gap-x-4 gap-y-2 ${mono ? 'grid-cols-[minmax(0,2fr)_minmax(0,3fr)]' : 'grid-cols-[8rem_minmax(0,1fr)]'}`}>
      {rows
        .filter(([, value]) => value !== null && value !== '' && value !== false)
        .map(([label, value]) => (
          <div key={label} className="col-span-2 grid grid-cols-subgrid">
            <dt className={`text-muted-foreground ${mono ? 'font-mono wrap-anywhere' : ''}`}>{label}</dt>
            <dd className="break-words">{value}</dd>
          </div>
        ))}
    </dl>
  )
}
