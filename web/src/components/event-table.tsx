import { SeverityLabel } from '@/components/severity'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { endpoint, type LogEvent } from '@/lib/api'

const timeFormat = new Intl.DateTimeFormat(undefined, {
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
})

interface Props {
  events: LogEvent[]
  onOpen: (event: LogEvent) => void
}

export function EventTable({ events, onOpen }: Props) {
  return (
    <Table className="text-xs">
      <TableHeader>
        <TableRow>
          <TableHead>Time</TableHead>
          <TableHead>Severity</TableHead>
          <TableHead>Host</TableHead>
          <TableHead>Event</TableHead>
          <TableHead>Source</TableHead>
          <TableHead>Destination</TableHead>
          <TableHead>User</TableHead>
          <TableHead>Action</TableHead>
          <TableHead className="w-full">Message</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {events.map((event) => (
          <TableRow key={event.event_id} className="cursor-pointer" onClick={() => onOpen(event)}>
            <TableCell className="tabular-nums">
              {/* A real button, so that rows can be opened with the keyboard. */}
              <button
                type="button"
                className="cursor-pointer rounded-sm underline-offset-2 hover:underline focus-visible:outline-2"
                aria-label={`Open event from ${timeFormat.format(new Date(event.timestamp))}`}
                title={event.timestamp}
              >
                {timeFormat.format(new Date(event.timestamp))}
              </button>
            </TableCell>
            <TableCell>
              <SeverityLabel severity={event.severity} />
            </TableCell>
            <TableCell className="max-w-40 truncate">{event.host}</TableCell>
            <TableCell className="max-w-56 truncate">{event.event_type || event.process}</TableCell>
            <TableCell className="font-mono">{endpoint(event.src_ip, event.src_port)}</TableCell>
            <TableCell className="font-mono">{endpoint(event.dst_ip, event.dst_port)}</TableCell>
            <TableCell className="max-w-32 truncate">{event.user}</TableCell>
            <TableCell>{event.action}</TableCell>
            <TableCell className="w-full max-w-0 min-w-72 truncate">{event.message}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
