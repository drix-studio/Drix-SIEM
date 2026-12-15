import type { Column } from '@/components/data-table'
import { SeverityLabel, SeverityMark } from '@/components/severity'
import type { Alert } from '@/lib/api'
import { ago, compact, full } from '@/lib/format'
import { entityText, STATUS_NAMES } from './describe'

export const ALERT_COLUMNS: Column<Alert>[] = [
  {
    id: 'severity',
    header: 'Severity',
    meta: { className: 'w-[5.75rem] hidden @2xl:table-cell' },
    cell: ({ row }) => <SeverityLabel severity={row.original.severity} />,
  },
  {
    id: 'alert',
    header: 'Alert',
    cell: ({ row: { original: alert } }) => (
      <>
        {/* A real button, so that alerts can be opened with the keyboard. */}
        <button type="button" className="flex max-w-full items-center gap-2 rounded-sm text-left font-medium">
          <SeverityMark severity={alert.severity} className="@2xl:hidden" />
          <span className="truncate">{alert.rule_name}</span>
        </button>
        <span className="block truncate text-muted-foreground" title={alert.summary}>
          {alert.summary}
        </span>
      </>
    ),
  },
  {
    id: 'about',
    header: 'About',
    meta: { className: 'w-48 hidden @4xl:table-cell font-mono' },
    cell: ({ row }) => <span title={entityText(row.original)}>{entityText(row.original)}</span>,
  },
  {
    id: 'events',
    header: 'Events',
    meta: { className: 'w-20 hidden @3xl:table-cell text-right' },
    cell: ({ row }) => (row.original.hits > 0 ? compact(row.original.hits) : '–'),
  },
  {
    id: 'last',
    header: 'Last seen',
    meta: { className: 'w-28' },
    cell: ({ row }) => <time title={full(row.original.last_seen)}>{ago(Date.parse(row.original.last_seen))}</time>,
  },
  {
    id: 'status',
    header: 'Status',
    meta: { className: 'w-28 hidden @2xl:table-cell' },
    cell: ({ row: { original: alert } }) => (
      <span className={alert.status === 'new' ? 'font-medium' : 'text-muted-foreground'}>{STATUS_NAMES[alert.status]}</span>
    ),
  },
]
