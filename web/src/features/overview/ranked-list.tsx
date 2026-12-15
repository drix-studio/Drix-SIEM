import type { ReactNode } from 'react'
import { Panel } from '@/components/panel'
import type { FacetValue } from '@/lib/api'
import { number } from '@/lib/format'
import { link } from '@/lib/router'

interface Props {
  title: string
  values: FacetValue[] | undefined
  url: (value: string) => string
  /** `note` is the facet's own note, such as the blocklists of an address. */
  describe?: (value: string, note: string | undefined) => { label: string; note?: string }
  mono?: boolean
  /** Shown when there are no values. */
  empty?: string
  /** Small print under the list, such as a data source's credit. */
  footer?: ReactNode
}

/** The most common values of one field. The bars compare them at a glance. */
export function RankedList({ title, values = [], url, describe, mono = false, empty = 'None in this period.', footer }: Props) {
  const top = values.slice(0, 8)
  const max = Math.max(1, ...top.map((v) => v.events))
  return (
    <Panel title={title}>
      {top.length === 0 && <p className="px-4 py-3 text-xs text-muted-foreground">{empty}</p>}
      <ol className="p-2 text-xs">
        {top.map(({ value, events, note: facetNote }) => {
          const { label, note } = describe?.(value, facetNote) ?? { label: value, note: undefined }
          return (
            <li key={value}>
              <a {...link(url(value))} className="relative flex h-8 items-center gap-2 rounded-md px-2 hover:bg-muted">
                <span aria-hidden className="absolute inset-y-1 left-0 rounded-sm bg-bar/20" style={{ width: `${(events / max) * 100}%` }} />
                <span title={label} className={`relative min-w-0 truncate ${mono ? 'font-mono' : ''}`}>
                  {label}
                </span>
                {note && <span className="relative shrink-0 text-muted-foreground">{note}</span>}
                <span className="relative ml-auto shrink-0 pl-2">{number(events)}</span>
              </a>
            </li>
          )
        })}
      </ol>
      {footer && <p className="px-4 pb-3 text-xs text-muted-foreground">{footer}</p>}
    </Panel>
  )
}
