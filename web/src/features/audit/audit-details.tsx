import { ChevronDownIcon, ChevronUpIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import type { AuditEntry } from '@/lib/api'
import { full } from '@/lib/format'
import { link } from '@/lib/router'
import { actionName, describeDetail, outcomeName, searchUrl } from './describe'

interface Props {
  entries: AuditEntry[]
  entry: AuditEntry | null
  onChange: (entry: AuditEntry | null) => void
}

/** Opens beside the list without blocking it, so you can keep clicking through rows. */
export function AuditDetails({ entries, entry, onChange }: Props) {
  const index = entries.findIndex((e) => e.id === entry?.id)
  const newer = entries[index - 1]
  const older = index < 0 ? undefined : entries[index + 1]
  return (
    <Sheet modal={false} open={entry !== null} onOpenChange={(open) => !open && onChange(null)}>
      <SheetContent
        className="gap-0 outline-none data-[side=right]:w-full data-[side=right]:sm:max-w-lg"
        // Focus goes to the panel itself, not to the first value that happens to be a link.
        onOpenAutoFocus={(e) => {
          e.preventDefault()
          if (e.target instanceof HTMLElement) e.target.focus()
        }}
        onInteractOutside={(e) => {
          // A click on another row switches to that entry instead of closing.
          if (e.target instanceof Element && e.target.closest('tr[data-row]')) e.preventDefault()
        }}
      >
        {entry && (
          <>
            <SheetHeader className="shrink-0 gap-1 border-b p-4">
              <div className="mb-3 flex gap-1.5">
                <Button size="sm" variant="outline" disabled={!newer} onClick={() => newer && onChange(newer)}>
                  <ChevronUpIcon aria-hidden /> Newer
                </Button>
                <Button size="sm" variant="outline" disabled={!older} onClick={() => older && onChange(older)}>
                  <ChevronDownIcon aria-hidden /> Older
                </Button>
              </div>
              <SheetTitle className="break-words">{actionName(entry.action)}</SheetTitle>
              <SheetDescription className="break-words">
                {entry.username} · {outcomeName(entry.outcome)}
              </SheetDescription>
            </SheetHeader>
            {/* The key starts each entry at the top again. */}
            <Details key={entry.id} entry={entry} />
          </>
        )}
      </SheetContent>
    </Sheet>
  )
}

type Row = [label: string, value: ReactNode]

function Details({ entry }: { entry: AuditEntry }) {
  const failed = entry.outcome !== 'success'
  const description = describeDetail(entry)
  const url = searchUrl(entry)
  const rows: Row[] = [
    ['Action', actionName(entry.action)],
    ['Time', full(entry.at)],
    ['User', entry.username],
    [
      'Result',
      <span key="result" className={failed ? 'text-destructive' : ''}>
        {outcomeName(entry.outcome)}
      </span>,
    ],
    ['Address', <span key="ip" className="font-mono wrap-anywhere">{entry.ip}</span>],
    [
      'Details',
      description &&
        (url ? (
          <a {...link(url)} title="Repeat this search" className="value-link rounded-sm">
            {description}
          </a>
        ) : (
          description
        )),
    ],
  ]
  const detail = entry.detail ?? {}
  const fields = Object.entries(detail).map(([name, value]): Row => [
    name,
    <span key={name} className="font-mono wrap-anywhere">
      {typeof value === 'object' ? JSON.stringify(value) : String(value)}
    </span>,
  ])
  return (
    <div className="min-h-0 flex-1 divide-y overflow-y-auto text-xs">
      <Section>
        <Definitions rows={rows} />
      </Section>
      {fields.length > 0 && (
        <Section title="Recorded detail">
          <Definitions rows={fields} mono />
        </Section>
      )}
    </div>
  )
}

function Section({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <section className="p-4">
      {title && (
        <div className="mb-2 flex h-6 items-center">
          <h3 className="text-sm font-medium">{title}</h3>
        </div>
      )}
      {children}
    </section>
  )
}

function Definitions({ rows, mono = false }: { rows: Row[]; mono?: boolean }) {
  return (
    <dl className={`grid gap-x-4 gap-y-2 ${mono ? 'grid-cols-[minmax(0,2fr)_minmax(0,3fr)]' : 'grid-cols-[8rem_minmax(0,1fr)]'}`}>
      {rows
        .filter(([, value]) => value !== null && value !== '' && value !== false)
        .map(([label, value]) => (
          <div key={label} className="col-span-2 grid grid-cols-subgrid">
            <dt className={`text-muted-foreground ${mono ? 'font-mono wrap-anywhere' : ''}`}>{label}</dt>
            <dd className="break-words">{value}</dd>
          </div>
        ))}
    </dl>
  )
}
