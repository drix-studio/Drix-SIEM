import { ShieldCheckIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { DataTable } from '@/components/data-table'
import { Panel } from '@/components/panel'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { EVENT_COLUMNS } from '@/features/events/event-columns'
import { EventDetails } from '@/features/events/event-details'
import { api, type LogEvent } from '@/lib/api'
import { day } from '@/lib/format'
import { link, navigate } from '@/lib/router'
import { useRequest } from '@/lib/use-request'
import type { EventsUrl } from './overview-page'

// The panel is narrow; the host is in the details.
const HIDDEN = { host: false }

export function SeriousEvents({ query, url }: { query: URLSearchParams; url: EventsUrl }) {
  const serious = useMemo(() => {
    const params = new URLSearchParams(query)
    params.set('min_severity', 'high')
    params.set('limit', '8')
    return params
  }, [query])
  const { data, error } = useRequest(api.search, serious)
  const [selected, setSelected] = useState<LogEvent | null>(null)
  return (
    <Panel
      title="Latest high and critical events"
      action={
        <a {...link(url({ min_severity: 'high' }))} className="rounded-sm text-xs text-primary hover:underline">
          View all
        </a>
      }
    >
      {error && (
        <div className="p-4">
          <ErrorState message={error} />
        </div>
      )}
      {!data && !error && <RowsSkeleton rows={8} />}
      {data?.events.length === 0 && (
        <EmptyState icon={ShieldCheckIcon} title="Nothing serious">
          No high or critical events in this period.
        </EmptyState>
      )}
      {data && data.events.length > 0 && (
        <DataTable
          label="Latest high and critical events"
          columns={EVENT_COLUMNS}
          rows={data.events}
          rowId={(event) => event.event_id}
          hidden={HIDDEN}
          selected={selected?.event_id}
          onOpen={setSelected}
          groupBy={(event) => day(event.timestamp)}
        />
      )}
      <EventDetails
        events={data?.events ?? []}
        event={selected}
        onChange={setSelected}
        onPivot={(field, value) => navigate(url({ [field]: value }))}
      />
    </Panel>
  )
}
