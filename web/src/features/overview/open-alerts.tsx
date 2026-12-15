import { ShieldCheckIcon } from 'lucide-react'
import { useState } from 'react'
import { Panel } from '@/components/panel'
import { SeverityMark } from '@/components/severity'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { type Alert, api, SEVERITIES } from '@/lib/api'
import { ago, full } from '@/lib/format'
import { link } from '@/lib/router'
import { useCan } from '@/lib/auth'
import { useRequest } from '@/lib/use-request'

const SHOWN = 6

/** The alerts nobody has closed yet, most severe first. */
export function OpenAlerts() {
  const canView = useCan()('view_alerts')
  const [query] = useState(() => (canView ? new URLSearchParams({ status: 'open' }) : null))
  const { data, error } = useRequest(api.alerts, query)
  if (!canView) return null
  const alerts = [...(data?.alerts ?? [])].sort(bySeverityThenTime)
  const more = alerts.length - SHOWN
  return (
    <Panel
      title="Open alerts"
      action={
        <a {...link('/alerts')} className="rounded-sm text-xs text-primary hover:underline">
          {more > 0 ? `All ${alerts.length}` : 'View all'}
        </a>
      }
    >
      {error && (
        <div className="p-4">
          <ErrorState message={error} />
        </div>
      )}
      {!data && !error && <RowsSkeleton rows={4} />}
      {data && alerts.length === 0 && (
        <EmptyState icon={ShieldCheckIcon} title="No open alerts">
          The detection rules found nothing that needs a look.
        </EmptyState>
      )}
      {alerts.length > 0 && (
        <ol className="p-2 text-xs">
          {alerts.slice(0, SHOWN).map((alert) => (
            <li key={alert.alert_id}>
              <a {...link(`/alerts?alert=${alert.alert_id}`)} className="grid gap-0.5 rounded-md px-2 py-1.5 hover:bg-muted">
                <span className="flex items-center gap-2">
                  <SeverityMark severity={alert.severity} />
                  <span className="sr-only">{alert.severity}:</span>
                  <span className="min-w-0 flex-1 truncate font-medium">{alert.rule_name}</span>
                  <time className="shrink-0 text-muted-foreground" title={full(alert.last_seen)}>
                    {ago(Date.parse(alert.last_seen))}
                  </time>
                </span>
                <span className="truncate pl-4 text-muted-foreground" title={alert.summary}>
                  {alert.summary}
                </span>
              </a>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  )
}

function bySeverityThenTime(a: Alert, b: Alert) {
  return SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity) || Date.parse(b.last_seen) - Date.parse(a.last_seen)
}
