import { XIcon } from 'lucide-react'
import { useState } from 'react'
import { SeverityMark } from '@/components/severity'
import { SEVERITIES, type Severity, type Summary } from '@/lib/api'
import type { Field, Filters } from '@/lib/filters'
import { compact, countryName, listNames, service, words } from '@/lib/format'

const PARSING: Record<string, string> = {
  parsed: 'Fully understood',
  partial: 'Unknown message',
  unparsed: 'Not recognised',
}

interface FacetConfig {
  facet: string
  field: Field
  title: string
  text?: (value: string) => string
  mono?: boolean
}

const FACETS: FacetConfig[] = [
  { facet: 'event_type', field: 'event_type', title: 'Event type', text: words },
  { facet: 'category', field: 'category', title: 'Category', text: words },
  { facet: 'action', field: 'action', title: 'Action', text: words },
  { facet: 'src_ip', field: 'ip', title: 'Source address', mono: true },
  { facet: 'country', field: 'country', title: 'Country', text: countryName },
  { facet: 'listed', field: 'ip', title: 'On a blocklist', mono: true },
  { facet: 'dst_port', field: 'port', title: 'Destination port', text: (p) => [p, service(p)].filter(Boolean).join(' · ') },
  { facet: 'user', field: 'user', title: 'User' },
  { facet: 'host', field: 'host', title: 'Host' },
  { facet: 'source_type', field: 'source_type', title: 'Source type' },
  { facet: 'parse_status', field: 'parse_status', title: 'Parsing', text: (s) => PARSING[s] ?? s },
]

interface Props {
  summary: Summary
  filters: Filters
  onChange: (change: Partial<Record<Field, string>>) => void
}

/** What the current results consist of. Choosing a value narrows the search to it. */
export function Facets({ summary, filters, onChange }: Props) {
  const toggle = (field: Field) => (value: string) => onChange({ [field]: filters[field] === value ? '' : value })
  return (
    // `minmax(0,…)`: a long address has to be cut off, not push the numbers out of view.
    <div className="grid grid-cols-[minmax(0,1fr)] gap-5 text-xs max-xl:grid-cols-[repeat(auto-fill,minmax(12rem,1fr))]">
      <FacetGroup title="Severity" rows={severityRows(summary)} selected={filters.min_severity} onToggle={toggle('min_severity')} />
      {FACETS.map(({ facet, field, title, text, mono }) => {
        const values = summary.facets[facet] ?? []
        if (values.length === 0) return null
        const rows = values.map(({ value, events, note }) => ({
          value,
          events,
          text: text?.(value) ?? value,
          mono,
          note: note && listNames(note),
        }))
        return <FacetGroup key={facet} title={title} rows={rows} selected={filters[field]} onToggle={toggle(field)} />
      })}
    </div>
  )
}

interface Row {
  value: string
  text: string
  /** Shown on hover, after the value. */
  note?: string
  events: number
  severity?: Severity
  mono?: boolean
}

/** The filter means "this severity or higher", so the numbers have to as well. */
function severityRows(summary: Summary): Row[] {
  const count = (severity: Severity) =>
    summary.buckets.reduce((sum, b) => sum + (b.counts[SEVERITIES.indexOf(severity)] ?? 0), 0)
  const critical = count('critical')
  const high = critical + count('high')
  const medium = high + count('medium')
  return [
    { value: 'critical', text: 'Critical', events: critical, severity: 'critical' },
    { value: 'high', text: 'High or higher', events: high, severity: 'high' },
    { value: 'medium', text: 'Medium or higher', events: medium, severity: 'medium' },
    { value: 'low', text: 'Low or higher', events: medium + count('low'), severity: 'low' },
  ]
}

const SHOWN = 5

function FacetGroup(props: { title: string; rows: Row[]; selected: string; onToggle: (value: string) => void }) {
  const [all, setAll] = useState(false)
  const more = props.rows.length - SHOWN
  return (
    <section>
      <h3 className="px-2 pb-1 font-medium text-muted-foreground">{props.title}</h3>
      <ul>
        {props.rows.slice(0, all ? undefined : SHOWN).map((row) => {
          const selected = row.value === props.selected
          return (
            <li key={row.value}>
              <button
                type="button"
                aria-pressed={selected}
                title={row.note ? `${row.text}: ${row.note}` : row.text}
                className="flex h-7 w-full items-center gap-2 rounded-md px-2 text-left hover:bg-sidebar-accent aria-pressed:bg-sidebar-accent aria-pressed:font-medium"
                onClick={() => props.onToggle(row.value)}
              >
                {row.severity && <SeverityMark severity={row.severity} />}
                <span className={`min-w-0 flex-1 truncate ${row.mono ? 'font-mono' : ''}`}>{row.text}</span>
                {selected ? <XIcon aria-hidden className="size-3.5 shrink-0" /> : <span className="text-muted-foreground">{compact(row.events)}</span>}
              </button>
            </li>
          )
        })}
      </ul>
      {more > 0 && (
        <button type="button" className="h-7 rounded-md px-2 text-muted-foreground hover:text-foreground" onClick={() => setAll(!all)}>
          {all ? 'Show fewer' : `Show ${more} more`}
        </button>
      )}
    </section>
  )
}
