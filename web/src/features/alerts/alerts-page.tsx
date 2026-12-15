import { RotateCwIcon, ShieldCheckIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { DataTable } from '@/components/data-table'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { Button } from '@/components/ui/button'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { api, type Alert } from '@/lib/api'
import { number, zone } from '@/lib/format'
import { navigate, useSearch } from '@/lib/router'
import { useRequest } from '@/lib/use-request'
import { ALERT_COLUMNS } from './alert-columns'
import { AlertDetails } from './alert-details'

const VIEWS = {
  open: 'Open',
  closed: 'Closed',
  all: 'All',
} as const
type View = keyof typeof VIEWS

export default function AlertsPage() {
  const search = new URLSearchParams(useSearch())
  const view: View = (Object.keys(VIEWS) as View[]).find((v) => v === search.get('status')) ?? 'open'
  const selected = search.get('alert')
  // A new object asks again, also for the same view: that is what refresh does.
  const [query, setQuery] = useState(() => new URLSearchParams({ status: view }))
  if (query.get('status') !== view) setQuery(new URLSearchParams({ status: view }))
  const refresh = () => setQuery(new URLSearchParams({ status: view }))
  const { data, error, loading } = useRequest(api.alerts, query)

  const go = (change: { status?: View; alert?: string | null }) => {
    const params = new URLSearchParams()
    const status = change.status ?? view
    if (status !== 'open') params.set('status', status)
    const alert = change.alert === undefined ? selected : change.alert
    if (alert) params.set('alert', alert)
    navigate(params.size > 0 ? `/alerts?${params}` : '/alerts')
  }
  const counts = data?.counts
  const tally = useMemo(
    () =>
      counts && {
        open: counts.new + counts.investigating,
        closed: counts.resolved + counts.false_positive,
        all: counts.new + counts.investigating + counts.resolved + counts.false_positive,
      },
    [counts],
  )
  const alerts = data?.alerts ?? []
  return (
    <>
      <PageHeader title="Alerts">
        <div className="flex flex-wrap items-center gap-2">
          <ToggleGroup
            type="single"
            variant="outline"
            aria-label="Which alerts"
            value={view}
            onValueChange={(value) => value && go({ status: value as View, alert: null })}
          >
            {(Object.keys(VIEWS) as View[]).map((v) => (
              <ToggleGroupItem key={v} value={v} className="gap-1.5 px-3">
                {VIEWS[v]}
                {tally && <span className="text-muted-foreground">{number(tally[v])}</span>}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          <Button variant="outline" size="icon" aria-label="Refresh" disabled={loading} onClick={refresh}>
            <RotateCwIcon aria-hidden className={loading ? 'animate-spin' : ''} />
          </Button>
        </div>
      </PageHeader>
      <p className="text-muted-foreground">
        The detection rules look at new events every minute. An attack that goes on stays one alert and keeps counting. Times in {zone}.
      </p>
      {error ? (
        <ErrorState message={error} onRetry={refresh} />
      ) : (
        <Panel className={`transition-opacity ${loading && data ? 'opacity-60' : ''}`}>
          {!data && <RowsSkeleton rows={8} />}
          {alerts.length > 0 && (
            <DataTable
              label="Alerts, most recent activity first"
              columns={ALERT_COLUMNS}
              rows={alerts}
              rowId={alertId}
              selected={selected ?? undefined}
              onOpen={(alert) => go({ alert: alert.alert_id })}
            />
          )}
          {data && alerts.length === 0 && (
            <EmptyState icon={ShieldCheckIcon} title={view === 'open' ? 'No open alerts' : 'No alerts here'}>
              {view === 'open'
                ? 'Nothing needs attention. New alerts appear here within a minute of the events that cause them.'
                : 'Alerts you mark as resolved or as a false alarm are kept here.'}
            </EmptyState>
          )}
        </Panel>
      )}
      <AlertDetails id={selected} onClose={() => go({ alert: null })} onChanged={refresh} />
    </>
  )
}

const alertId = (alert: Alert) => alert.alert_id
