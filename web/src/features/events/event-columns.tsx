import type { Column } from '@/components/data-table'
import { SeverityLabel, SeverityMark } from '@/components/severity'
import type { LogEvent } from '@/lib/api'
import { clockSeconds, endpoint, eventMessage, eventName, full } from '@/lib/format'

const source = (event: LogEvent) => endpoint(event.src_ip, event.src_port)
const destination = (event: LogEvent) => endpoint(event.dst_ip, event.dst_port)

/**
 * Where there is little room, columns disappear from right to left and what they
 * said moves under the event's name.
 */
export const EVENT_COLUMNS: Column<LogEvent>[] = [
  {
    id: 'time',
    header: 'Time',
    meta: { className: 'w-[5.5rem] font-mono' },
    cell: ({ row: { original: event } }) => (
      // A real button, so that rows can be opened with the keyboard.
      <button type="button" className="rounded-sm" title={full(event.timestamp)} aria-label={`${eventName(event)}, ${full(event.timestamp)}`}>
        {clockSeconds(event.timestamp)}
      </button>
    ),
  },
  {
    id: 'event',
    header: 'Event',
    meta: { className: '@4xl:w-48' },
    cell: ({ row: { original: event } }) => (
      <>
        <span className="flex items-center gap-2">
          <SeverityMark severity={event.severity} className="@2xl:hidden" />
          <span className="truncate">{eventName(event)}</span>
        </span>
        <span className="block truncate text-muted-foreground @4xl:hidden">{eventMessage(event)}</span>
        {event.src_ip && (
          <span className="block truncate font-mono text-muted-foreground @2xl:hidden">
            {[source(event), destination(event)].filter(Boolean).join(' → ')}
          </span>
        )}
      </>
    ),
  },
  {
    id: 'severity',
    header: 'Severity',
    meta: { className: 'w-[5.75rem] hidden @2xl:table-cell' },
    cell: ({ row }) => <SeverityLabel severity={row.original.severity} />,
  },
  {
    id: 'source',
    header: 'Source',
    meta: { className: 'w-[10.75rem] hidden @2xl:table-cell font-mono' },
    cell: ({ row }) => source(row.original),
  },
  {
    id: 'destination',
    header: 'Destination',
    meta: { className: 'w-[10.75rem] hidden @2xl:table-cell font-mono' },
    cell: ({ row }) => destination(row.original),
  },
  {
    id: 'host',
    header: 'Host',
    meta: { className: 'w-28 hidden @6xl:table-cell' },
    cell: ({ row }) => row.original.host,
  },
  {
    id: 'message',
    header: 'Message',
    meta: { className: 'hidden @4xl:table-cell text-muted-foreground' },
    cell: ({ row }) => eventMessage(row.original),
  },
]

/** Columns that can be switched off. Time and event identify a row, so they stay. */
export const OPTIONAL_COLUMNS = EVENT_COLUMNS.slice(2).map(({ id, header }) => ({ id: String(id), name: String(header) }))
