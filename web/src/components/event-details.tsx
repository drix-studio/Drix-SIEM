import { SeverityLabel } from '@/components/severity'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { endpoint, type LogEvent } from '@/lib/api'
import type { Field } from '@/lib/filters'

interface Props {
  event: LogEvent | null
  onClose: () => void
  /** Starts a new search for one value: the basic move of every investigation. */
  onPivot: (field: Field, value: string) => void
}

export function EventDetails({ event, onClose, onPivot }: Props) {
  return (
    <Sheet open={event !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-2xl">
        {event && <Details event={event} onPivot={onPivot} />}
      </SheetContent>
    </Sheet>
  )
}

function Details({ event, onPivot }: { event: LogEvent; onPivot: Props['onPivot'] }) {
  const fields: [label: string, value: string, pivot?: [Field, string]][] = [
    ['Time', event.timestamp],
    ['Received', event.ingested_at],
    ['Source', endpoint(event.src_ip, event.src_port), ['ip', event.src_ip ?? '']],
    ['Destination', endpoint(event.dst_ip, event.dst_port), ['ip', event.dst_ip ?? '']],
    ['User', event.user, ['user', event.user]],
    ['Host', event.host, ['host', event.host]],
    ['Action', event.action],
    ['Outcome', event.outcome],
    ['Category', event.event_category, ['category', event.event_category]],
    ['Process', event.process],
    ['Source type', event.source_type, ['source_type', event.source_type]],
    ['Delivered by', `${event.sender_ip ?? 'unknown'} over ${event.transport}`],
    ['Parse status', event.parse_status],
    ['Event ID', event.event_id],
  ]
  return (
    <>
      <SheetHeader>
        <SheetTitle className="pr-8 break-words">{event.event_type || event.process || 'Event'}</SheetTitle>
        <SheetDescription className="break-words">{event.message}</SheetDescription>
      </SheetHeader>
      <div className="grid gap-6 px-4 pb-6 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityLabel severity={event.severity} />
          {event.tags.map((tag) => (
            <Badge key={tag} variant="outline">
              {tag}
            </Badge>
          ))}
        </div>
        <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1">
          {fields
            .filter(([, value]) => value)
            .map(([label, value, pivot]) => (
              <div key={label} className="col-span-2 grid min-h-7 grid-cols-subgrid items-center">
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="flex items-center justify-between gap-2">
                  <span className="min-w-0 break-words">{value}</span>
                  {pivot && (
                    <Button
                      size="xs"
                      variant="outline"
                      aria-label={`Search for ${label.toLowerCase()} ${pivot[1]}`}
                      onClick={() => onPivot(...pivot)}
                    >
                      Search
                    </Button>
                  )}
                </dd>
              </div>
            ))}
        </dl>
        {Object.keys(event.attributes).length > 0 && (
          <section className="grid gap-2">
            <h3 className="font-medium">Other fields</h3>
            <dl className="grid grid-cols-[minmax(8rem,auto)_1fr] gap-x-4 gap-y-1 font-mono text-xs">
              {Object.entries(event.attributes).map(([key, value]) => (
                <div key={key} className="col-span-2 grid grid-cols-subgrid">
                  <dt className="break-all text-muted-foreground">{key}</dt>
                  <dd className="break-all">{value}</dd>
                </div>
              ))}
            </dl>
          </section>
        )}
        <section className="grid gap-2">
          <h3 className="font-medium">Raw log line</h3>
          <pre className="rounded-md bg-muted p-3 text-xs break-all whitespace-pre-wrap">{event.raw}</pre>
        </section>
      </div>
    </>
  )
}
