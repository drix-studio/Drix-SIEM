import { SearchIcon, XIcon } from 'lucide-react'
import { AnimatePresence, domAnimation, LazyMotion, MotionConfig } from 'motion/react'
import * as m from 'motion/react-m'
import { type FormEvent, useState } from 'react'
import { Button } from '@/components/ui/button'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group'
import { FIELD_NAMES, FIELDS, type Field, type Filters, parseSearch, timeOnly } from '@/lib/filters'
import { words } from '@/lib/format'

interface Props {
  filters: Filters
  onChange: (change: Partial<Filters>) => void
}

export function SearchBox({ filters, onChange }: Props) {
  const [text, setText] = useState(filters.q)
  // Follow changes made elsewhere, such as the Back button.
  const [applied, setApplied] = useState(filters.q)
  if (applied !== filters.q) {
    setApplied(filters.q)
    setText(filters.q)
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    const found = parseSearch(text)
    setText(found.q ?? '')
    onChange({ ...found, q: found.q ?? '' })
  }
  return (
    <form onSubmit={submit} role="search">
      <InputGroup className="h-10 bg-card">
        <InputGroupAddon>
          <SearchIcon aria-hidden />
        </InputGroupAddon>
        <InputGroupInput
          aria-label="Search events"
          placeholder="Search text, or ip:203.0.113.5 port:22 user:anna"
          maxLength={256}
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <InputGroupAddon align="inline-end">
          <InputGroupButton type="submit" variant="default" size="sm">
            Search
          </InputGroupButton>
        </InputGroupAddon>
      </InputGroup>
    </form>
  )
}

const READABLE: Field[] = ['min_severity', 'category', 'action', 'event_type', 'parse_status']
const valueText = (field: Field, value: string) => (READABLE.includes(field) ? words(value) : value)

/** The filters in use. Each one can be removed. */
export function ActiveFilters({ filters, onChange }: Props) {
  const active = FIELDS.filter((field) => filters[field] !== '')
  return (
    <LazyMotion features={domAnimation} strict>
      <MotionConfig reducedMotion="user" transition={{ duration: 0.15 }}>
        <AnimatePresence initial={false}>
          {active.length > 0 && (
            // Opening and closing the row moves the page instead of making it jump.
            <m.div
              initial={{ height: 0, opacity: 0 }}
              animate={{ height: 'auto', opacity: 1 }}
              exit={{ height: 0, opacity: 0 }}
              className="overflow-hidden"
            >
              <ul aria-label="Active filters" className="flex flex-wrap items-center gap-2 pt-3 text-xs">
                {active.map((field) => {
                  const label = field === 'q' ? 'Text' : FIELD_NAMES[field].label
                  return (
                    <li key={field} className="flex h-7 items-center rounded-md border bg-card pl-2">
                      <span className="text-muted-foreground">{label}</span>
                      <span className="max-w-60 truncate pl-1.5">{valueText(field, filters[field])}</span>
                      <button
                        type="button"
                        aria-label={`Remove filter ${label}`}
                        className="grid h-full w-7 place-items-center rounded-md text-muted-foreground hover:text-foreground"
                        onClick={() => onChange({ [field]: '' })}
                      >
                        <XIcon aria-hidden className="size-3.5" />
                      </button>
                    </li>
                  )
                })}
                <li>
                  <Button variant="ghost" size="sm" className="text-muted-foreground" onClick={() => onChange(timeOnly(filters))}>
                    Clear all
                  </Button>
                </li>
              </ul>
            </m.div>
          )}
        </AnimatePresence>
      </MotionConfig>
    </LazyMotion>
  )
}
