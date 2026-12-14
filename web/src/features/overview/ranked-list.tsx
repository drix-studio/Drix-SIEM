import { Panel } from '@/components/panel'
import type { FacetValue } from '@/lib/api'
import { number } from '@/lib/format'
import { link } from '@/lib/router'

interface Props {
  title: string
  values: FacetValue[] | undefined
  url: (value: string) => string
  describe?: (value: string) => { label: string; note?: string }
  mono?: boolean
}

/** The most common values of one field. The bars compare them at a glance. */
export function RankedList({ title, values = [], url, describe, mono = false }: Props) {
  const top = values.slice(0, 8)
  const max = Math.max(1, ...top.map((v) => v.events))
  return (
    <Panel title={title}>
      {top.length === 0 && <p className="px-4 py-3 text-xs text-muted-foreground">None in this period.</p>}
      <ol className="p-2 text-xs">
        {top.map(({ value, events }) => {
          const { label, note } = describe?.(value) ?? { label: value, note: undefined }
          return (
            <li key={value}>
              <a {...link(url(value))} className="relative flex h-8 items-center gap-2 rounded-md px-2 hover:bg-muted">
                <span aria-hidden className="absolute inset-y-1 left-0 rounded-sm bg-bar/20" style={{ width: `${(events / max) * 100}%` }} />
                <span className={`relative truncate ${mono ? 'font-mono' : ''}`}>{label}</span>
                {note && <span className="relative shrink-0 text-muted-foreground">{note}</span>}
                <span className="relative ml-auto pl-2">{number(events)}</span>
              </a>
            </li>
          )
        })}
      </ol>
    </Panel>
  )
}
