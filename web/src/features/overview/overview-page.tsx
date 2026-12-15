import { InboxIcon } from 'lucide-react'
import { FixedPeriodEmpty } from '@/components/fixed-period-empty'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { RangePicker } from '@/components/range-picker'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { Skeleton } from '@/components/ui/skeleton'
import { Timeline } from '@/features/timeline/timeline'
import { api, type Summary } from '@/lib/api'
import { type Filters, LATEST, timeOnly, toUrl } from '@/lib/filters'
import { countryName, listNames, service, words } from '@/lib/format'
import { navigate } from '@/lib/router'
import { queryTime, useQuery } from '@/lib/use-query'
import { useRequest } from '@/lib/use-request'
import { KeyFigures } from './key-figures'
import { OpenAlerts } from './open-alerts'
import { RankedList } from './ranked-list'
import { SeriousEvents } from './serious-events'

/** The events page for the same period, with the given filters. */
export type EventsUrl = (change?: Partial<Filters>) => string

export default function OverviewPage() {
  const { filters: all, query, problem, refresh } = useQuery(timeOnly)
  const filters = timeOnly(all)
  const { data, error, loading } = useRequest(api.summary, query)
  const url: EventsUrl = (change) => `/events${toUrl({ ...filters, ...change })}`
  return (
    <>
      <PageHeader title="Overview">
        <RangePicker
          key={`${filters.range}${filters.from}${filters.to}`}
          value={filters}
          loading={loading}
          onChange={(time) => navigate(`/${toUrl({ ...filters, ...time })}`)}
          onRefresh={refresh}
        />
      </PageHeader>
      {(problem || error) && <ErrorState message={problem || error} onRetry={problem ? undefined : refresh} />}
      {!problem && !error && !data && <Loading />}
      {!problem && !error && data && query && (
        <div className={`grid grid-cols-[minmax(0,1fr)] gap-4 transition-opacity ${loading ? 'opacity-60' : ''}`}>
          <KeyFigures summary={data} filters={filters} url={url} />
          {data.figures.total === 0 ? (
            <NoEvents filters={filters} onLatest={() => navigate(`/${toUrl({ ...filters, ...LATEST })}`)} />
          ) : (
            <Content data={data} query={query} url={url} />
          )}
        </div>
      )}
    </>
  )
}

function Content({ data, query, url }: { data: Summary; query: URLSearchParams; url: EventsUrl }) {
  const { facets } = data
  return (
    <>
      <Panel title="Events over time">
        <Timeline
          summary={data}
          {...queryTime(query)}
          onSelect={(from, to) =>
            navigate(url({ range: 'custom', from: new Date(from).toISOString(), to: new Date(to).toISOString() }))
          }
        />
      </Panel>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <SeriousEvents query={query} url={url} />
        <OpenAlerts />
      </div>
      <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
        <RankedList title="Source addresses" values={facets['src_ip']} url={(ip) => url({ ip })} mono />
        <RankedList
          title="Countries"
          values={facets['country']}
          url={(country) => url({ country })}
          describe={(code) => ({ label: countryName(code), note: code })}
          footer={
            <>
              IP geolocation by{' '}
              <a href="https://db-ip.com" target="_blank" rel="noreferrer noopener" className="underline underline-offset-2">
                DB-IP
              </a>
            </>
          }
        />
        <RankedList
          title="On a blocklist"
          values={facets['listed']}
          url={(ip) => url({ ip })}
          describe={(ip, note) => ({ label: ip, note: note && listNames(note) })}
          mono
          empty="No listed addresses in this period."
        />
        <RankedList
          title="Destination ports"
          values={facets['dst_port']}
          url={(port) => url({ port })}
          describe={(port) => ({ label: port, note: service(port) })}
        />
        <RankedList
          title="Event types"
          values={facets['event_type']}
          url={(event_type) => url({ event_type })}
          describe={(type) => ({ label: words(type) })}
        />
        <RankedList title="Hosts" values={facets['host']} url={(host) => url({ host })} />
      </div>
    </>
  )
}

function NoEvents({ filters, onLatest }: { filters: Filters; onLatest: () => void }) {
  if (filters.range === 'custom') {
    return (
      <Panel>
        <FixedPeriodEmpty filters={filters} onLatest={onLatest} />
      </Panel>
    )
  }
  return (
    <Panel>
      <EmptyState icon={InboxIcon} title="No events in this period">
        Choose a longer period, or check that your devices send syslog to port 514 on this server.
      </EmptyState>
    </Panel>
  )
}

function Loading() {
  return (
    <>
      <Skeleton className="h-28 rounded-xl" />
      <Skeleton className="h-72 rounded-xl" />
      <Panel>
        <RowsSkeleton rows={8} />
      </Panel>
    </>
  )
}
