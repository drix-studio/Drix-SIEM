import type { Column } from '@/components/data-table'
import { AddressHint } from '@/components/address-facts'
import { Endpoint } from '@/components/endpoint'
import { SeverityLabel, SeverityMark } from '@/components/severity'
import type { LogEvent } from '@/lib/api'
import { clockSeconds, eventMessage, eventName, full } from '@/lib/format'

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
            <Endpoint ip={event.src_ip} port={event.src_port} />
            {event.dst_ip && ' → '}
            {event.dst_ip && <Endpoint ip={event.dst_ip} port={event.dst_port} />}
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
    meta: { className: 'w-[13rem] hidden @2xl:table-cell font-mono' },
    cell: ({ row: { original: event } }) => (
      <>
        <Endpoint ip={event.src_ip} port={event.src_port} />
        {event.src_ip && <AddressHint country={event.src_country} lists={event.src_lists} />}
      </>
    ),
  },
  {
    id: 'destination',
    header: 'Destination',
    meta: { className: 'w-[13rem] hidden @2xl:table-cell font-mono' },
    cell: ({ row: { original: event } }) => (
      <>
        <Endpoint ip={event.dst_ip} port={event.dst_port} />
        {event.dst_ip && <AddressHint country={event.dst_country} lists={event.dst_lists} />}
      </>
    ),
  },
  {
    id: 'host',
    header: 'Host',
    meta: { className: 'w-48 hidden @6xl:table-cell' },
    cell: ({ row }) => <span title={row.original.host}>{row.original.host}</span>,
  },
  {
    id: 'message',
    header: 'Message',
    meta: { className: 'hidden @4xl:table-cell text-muted-foreground' },
    cell: ({ row }) => <span title={eventMessage(row.original)}>{eventMessage(row.original)}</span>,
  },
]

/** Columns that can be switched off. Time and event identify a row, so they stay. */
export const OPTIONAL_COLUMNS = EVENT_COLUMNS.slice(2).map(({ id, header }) => ({ id: String(id), name: String(header) }))
