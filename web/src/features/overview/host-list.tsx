import { type Column, DataTable } from '@/components/data-table'
import { Panel } from '@/components/panel'
import type { FacetValue } from '@/lib/api'
import { ago, full, number } from '@/lib/format'

const COLUMNS: Column<FacetValue>[] = [
  {
    id: 'host',
    header: 'Host',
    cell: ({ row }) => (
      <button type="button" className="max-w-full truncate rounded-sm">
        {row.original.value}
      </button>
    ),
  },
  { id: 'events', header: 'Events', meta: { className: 'w-20 text-right' }, cell: ({ row }) => number(row.original.events) },
  {
    id: 'last',
    header: 'Last event',
    meta: { className: 'w-28 text-right text-muted-foreground' },
    cell: ({ row }) => <time title={full(row.original.last_seen)}>{ago(row.original.last_seen)}</time>,
  },
]

/** A host that went quiet is easy to miss anywhere else. */
export function HostList({ hosts, onOpen }: { hosts: FacetValue[] | undefined; onOpen: (host: string) => void }) {
  return (
    <Panel title="Hosts reporting">
      <DataTable label="Hosts reporting" columns={COLUMNS} rows={hosts ?? EMPTY} rowId={hostId} onOpen={(host) => onOpen(host.value)} />
    </Panel>
  )
}

const EMPTY: FacetValue[] = []
const hostId = (host: FacetValue) => host.value
