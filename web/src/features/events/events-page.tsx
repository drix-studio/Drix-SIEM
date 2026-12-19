import { SearchXIcon, SlidersHorizontalIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { DataTable } from '@/components/data-table'
import { FixedPeriodEmpty } from '@/components/fixed-period-empty'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { RangePicker } from '@/components/range-picker'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Timeline } from '@/features/timeline/timeline'
import { api, type LogEvent } from '@/lib/api'
import { type Filters, LATEST, timeOnly, toUrl } from '@/lib/filters'
import { day, number, zone } from '@/lib/format'
import { navigate } from '@/lib/router'
import { useOlder } from '@/lib/use-older'
import { queryTime, useQuery } from '@/lib/use-query'
import { useRequest } from '@/lib/use-request'
import { ColumnMenu } from './column-menu'
import { EVENT_COLUMNS } from './event-columns'
import { EventDetails } from './event-details'
import { Facets } from './facets'
import { ActiveFilters, SearchBox } from './search-box'
import { useHiddenColumns } from './use-hidden-columns'

export default function EventsPage() {
  const { filters, query, problem, refresh } = useQuery()
  const summary = useRequest(api.summary, query)
  const first = useRequest(api.search, query)
  const older = useOlder(query, first.data?.next_cursor ?? null, fetchOlder)
  const [selected, setSelected] = useState<LogEvent | null>(null)
  const [showFacets, setShowFacets] = useState(false)
  const [hidden, setVisible] = useHiddenColumns()

  const events = useMemo(() => [...(first.data?.events ?? []), ...older.rows], [first.data, older.rows])
  const loading = summary.loading || first.loading
  const error = problem || first.error || summary.error
  const total = summary.data?.figures.total ?? 0

  const go = (change: Partial<Filters>) => {
    setSelected(null)
    navigate(`/events${toUrl({ ...filters, ...change })}`)
  }
  return (
    <>
      <PageHeader title="Events">
        <RangePicker
          key={`${filters.range}${filters.from}${filters.to}`}
          value={filters}
          loading={loading}
          onChange={go}
          onRefresh={refresh}
        />
      </PageHeader>
      <div>
        <SearchBox filters={filters} onChange={go} />
        <ActiveFilters filters={filters} onChange={go} />
      </div>
      {error ? (
        <ErrorState message={error} onRetry={problem ? undefined : refresh} />
      ) : (
        <div className={`grid grid-cols-[minmax(0,1fr)] gap-4 transition-opacity ${loading && first.data ? 'opacity-60' : ''}`}>
          {(!summary.data || total > 0) && (
            <Panel>
              {summary.data && query ? (
                <Timeline
                  height={72}
                  summary={summary.data}
                  {...queryTime(query)}
                  onSelect={(from, to) => go({ range: 'custom', from: new Date(from).toISOString(), to: new Date(to).toISOString() })}
                />
              ) : (
                <Skeleton className="m-4 h-40" />
              )}
            </Panel>
          )}
          <div className="grid items-start gap-4 xl:grid-cols-[13.5rem_minmax(0,1fr)]">
            <div>
              <Button variant="outline" className="xl:hidden" aria-expanded={showFacets} onClick={() => setShowFacets(!showFacets)}>
                <SlidersHorizontalIcon aria-hidden /> {showFacets ? 'Hide filters' : 'Filters'}
              </Button>
              <div className={`max-xl:pt-4 xl:-ml-2 xl:block xl:pt-3 ${showFacets ? '' : 'hidden'}`}>
                {summary.data ? <Facets summary={summary.data} filters={filters} onChange={go} /> : <Skeleton className="ml-2 h-96" />}
              </div>
            </div>
            <Panel>
              <div className="flex h-11 items-center justify-between gap-3 border-b px-4">
                <p aria-live="polite" className="truncate text-xs text-muted-foreground">
                  {summary.data ? (
                    <>
                      <span className="font-medium text-foreground">{number(total)}</span> {total === 1 ? 'event' : 'events'}
                      {events.length < total && `, newest ${number(events.length)} shown`}
                      <span className="max-sm:hidden"> · Times in {zone}</span>
                    </>
                  ) : (
                    'Loading…'
                  )}
                </p>
                <ColumnMenu hidden={hidden} onChange={setVisible} />
              </div>
              {!first.data && <RowsSkeleton rows={12} />}
              {events.length > 0 && (
                <DataTable
                  label="Events, newest first"
                  columns={EVENT_COLUMNS}
                  rows={events}
                  rowId={eventId}
                  hidden={hidden}
                  selected={selected?.event_id}
                  onOpen={setSelected}
                  groupBy={eventDay}
                  virtualize
                  onEndReached={() => {
                    if (older.hasMore && !older.busy && !older.error && !loading) older.load()
                  }}
                />
              )}
              {first.data && events.length === 0 && filters.range === 'custom' && toUrl(filters) === toUrl(timeOnly(filters)) ? (
                <FixedPeriodEmpty filters={filters} onLatest={() => go(LATEST)} />
              ) : (
                first.data &&
                events.length === 0 && (
                  <EmptyState
                    icon={SearchXIcon}
                    title="No matching events"
                    action={
                      <Button variant="outline" onClick={() => go(timeOnly(filters))}>
                        Clear all filters
                      </Button>
                    }
                  >
                    Try a longer period or remove a filter.
                  </EmptyState>
                )
              )}
              {(older.hasMore || older.error) && (
                <div className="border-t p-2">
                  {older.error && <p className="px-2 pb-2 text-destructive">{older.error}</p>}
                  <Button variant="ghost" className="w-full" disabled={older.busy || loading} onClick={older.load}>
                    {older.busy ? 'Loading…' : 'Load older events'}
                  </Button>
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}
      <EventDetails
        events={events}
        event={selected}
        onChange={setSelected}
        onPivot={(field, value) => go({ ...timeOnly(filters), [field]: value })}
      />
    </>
  )
}

const eventId = (event: LogEvent) => event.event_id
const eventDay = (event: LogEvent) => day(event.timestamp)

async function fetchOlder(query: URLSearchParams, cursor: string) {
  const params = new URLSearchParams(query)
  params.set('cursor', cursor)
  const page = await api.search(params)
  return { rows: page.events, next: page.next_cursor }
}
