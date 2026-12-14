import type { Column } from '@/components/data-table'
import type { AuditEntry } from '@/lib/api'
import { clockSeconds, full } from '@/lib/format'
import { AuditDetail } from './audit-detail'
import { actionName, outcomeName } from './describe'

const failed = (entry: AuditEntry) => entry.outcome !== 'success'

export const AUDIT_COLUMNS: Column<AuditEntry>[] = [
  {
    id: 'time',
    header: 'Time',
    meta: { className: 'w-[5.5rem] font-mono' },
    cell: ({ row }) => <time title={full(row.original.at)}>{clockSeconds(row.original.at)}</time>,
  },
  {
    id: 'action',
    header: 'Action',
    meta: { className: '@2xl:w-44' },
    cell: ({ row: { original: entry } }) => (
      <>
        <span className={failed(entry) ? 'text-destructive @2xl:text-foreground' : ''}>
          {actionName(entry.action)}
          {failed(entry) && <span className="@2xl:hidden">: {outcomeName(entry.outcome).toLowerCase()}</span>}
        </span>
        <span className="block truncate text-muted-foreground @2xl:hidden">{entry.username}</span>
        <span className="block truncate text-muted-foreground @2xl:hidden">
          <AuditDetail entry={entry} />
        </span>
      </>
    ),
  },
  { id: 'user', header: 'User', meta: { className: 'w-36 hidden @2xl:table-cell' }, cell: ({ row }) => row.original.username },
  {
    id: 'result',
    header: 'Result',
    meta: { className: 'w-28 hidden @2xl:table-cell' },
    cell: ({ row: { original: entry } }) => (
      <span className={failed(entry) ? 'text-destructive' : 'text-muted-foreground'}>{outcomeName(entry.outcome)}</span>
    ),
  },
  { id: 'detail', header: 'Details', meta: { className: 'hidden @2xl:table-cell' }, cell: ({ row }) => <AuditDetail entry={row.original} /> },
  {
    id: 'address',
    header: 'Address',
    meta: { className: 'w-40 hidden @4xl:table-cell font-mono text-muted-foreground' },
    cell: ({ row }) => row.original.ip,
  },
]
