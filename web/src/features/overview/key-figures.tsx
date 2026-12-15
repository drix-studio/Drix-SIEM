import { ShieldAlertIcon } from 'lucide-react'
import { Panel } from '@/components/panel'
import { SeverityMark } from '@/components/severity'
import type { Figures, Summary } from '@/lib/api'
import { type Filters, RANGES } from '@/lib/filters'
import { change, number } from '@/lib/format'
import { link } from '@/lib/router'
import type { EventsUrl } from './overview-page'

interface Figure {
  label: string
  key: keyof Figures
  url?: string
}

/** The numbers have no good or bad colour: more blocked traffic can be either. */
export function KeyFigures({ summary, filters, url }: { summary: Summary; filters: Filters; url: EventsUrl }) {
  const { figures, previous } = summary
  const before = filters.range === 'custom' ? 'the period before' : `the previous ${RANGES[filters.range].label.replace('Last ', '')}`
  const items: Figure[] = [
    { label: 'Events', key: 'total', url: url() },
    { label: 'Blocked', key: 'blocked', url: url({ action: 'blocked' }) },
    { label: 'High or critical', key: 'high', url: url({ min_severity: 'high' }) },
    { label: 'Blocklisted traffic', key: 'listed', url: url({ intel: 'listed' }) },
    { label: 'Not fully understood', key: 'unrecognised', url: url({ parse_status: 'incomplete' }) },
  ]
  return (
    <Panel>
      {/* The 1px gaps show the border colour: dividers that work for any number of columns. */}
      <dl className="grid grid-cols-2 gap-px bg-border @2xl:grid-cols-5">
        {items.map(({ label, key, url }) => {
          const percent = change(figures[key], previous?.[key])
          return (
            <div key={key} className="relative bg-card p-4 first:@max-2xl:col-span-2 has-[a:hover]:bg-muted">
              <dt className="flex items-center gap-2 text-xs text-muted-foreground">
                {key === 'high' && figures.high > 0 && <SeverityMark severity="high" />}
                {key === 'listed' && figures.listed > 0 && <ShieldAlertIcon aria-hidden className="size-3.5 text-warning" />}
                {url ? (
                  // The link covers the whole cell.
                  <a {...link(url)} className="after:absolute after:inset-0">
                    {label}
                  </a>
                ) : (
                  label
                )}
              </dt>
              <dd className="mt-1 text-2xl font-semibold tracking-tight">{number(figures[key])}</dd>
              <dd className="mt-1 text-xs text-muted-foreground" title={previous ? `${number(previous[key])} in ${before}` : undefined}>
                {percent ? `${percent} from ${number(previous?.[key] ?? 0)}` : previous ? 'None before' : 'No earlier data'}
              </dd>
            </div>
          )
        })}
      </dl>
    </Panel>
  )
}
