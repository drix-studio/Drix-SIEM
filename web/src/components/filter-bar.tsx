import { type FormEvent, type ReactNode, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { DEFAULT_FILTERS, type Field, type Filters, RANGES, toLocalInput } from '@/lib/filters'

const CHOICES: { field: Field; label: string; any: string; options: [value: string, label: string][] }[] = [
  {
    field: 'min_severity',
    label: 'Severity',
    any: 'Any severity',
    options: [
      ['low', 'Low or higher'],
      ['medium', 'Medium or higher'],
      ['high', 'High or higher'],
      ['critical', 'Critical only'],
    ],
  },
  {
    field: 'category',
    label: 'Category',
    any: 'Any category',
    options: [
      ['authentication', 'Authentication'],
      ['configuration', 'Configuration'],
      ['intrusion_detection', 'Intrusion detection'],
      ['network', 'Network'],
      ['system', 'System'],
      ['vpn', 'VPN'],
      ['wireless', 'Wireless'],
      ['unknown', 'Unknown'],
    ],
  },
  {
    field: 'action',
    label: 'Action',
    any: 'Any action',
    options: [
      ['allowed', 'Allowed'],
      ['blocked', 'Blocked'],
      ['detected', 'Detected'],
    ],
  },
  {
    field: 'parse_status',
    label: 'Parsing',
    any: 'Any parse status',
    options: [
      ['parsed', 'Fully parsed'],
      ['partial', 'Unknown message format'],
      ['unparsed', 'Not recognised'],
    ],
  },
]

const TEXT_FIELDS: { field: Field; label: string; placeholder: string }[] = [
  { field: 'ip', label: 'IP address', placeholder: 'Source or destination' },
  { field: 'host', label: 'Host', placeholder: 'Exact name' },
  { field: 'user', label: 'User', placeholder: 'Exact name' },
  { field: 'source_type', label: 'Source type', placeholder: 'For example unifi' },
]

/** Radix Select does not allow an empty string as an item's value. */
const ANY = 'any'

interface Props {
  applied: Filters
  busy: boolean
  onSearch: (filters: Filters) => void
}

/** Edits stay local until Search is pressed: every search is an audited action. */
export function FilterBar({ applied, busy, onSearch }: Props) {
  const [draft, setDraft] = useState(applied)
  const set = (change: Partial<Filters>) => setDraft((d) => ({ ...d, ...change }))

  function submit(event: FormEvent) {
    event.preventDefault()
    onSearch(draft)
  }

  function setRange(range: Filters['range']) {
    if (range !== 'custom') return set({ range })
    const now = new Date()
    const minutes = draft.range === 'custom' ? 60 : RANGES[draft.range].minutes
    set({
      range,
      from: draft.from || toLocalInput(new Date(now.getTime() - minutes * 60_000)),
      to: draft.to || toLocalInput(now),
    })
  }

  return (
    <form onSubmit={submit} className="grid gap-3 border-b p-4">
      <div className="flex flex-wrap items-end gap-3">
        <FieldBox id="q" label="Search text" className="min-w-60 flex-1">
          <Input
            id="q"
            type="search"
            maxLength={256}
            placeholder="Text in the message or raw log line"
            value={draft.q}
            onChange={(e) => set({ q: e.target.value })}
          />
        </FieldBox>
        <FieldBox id="range" label="Time range" className="w-44">
          <Select value={draft.range} onValueChange={(v) => setRange(v as Filters['range'])}>
            <SelectTrigger id="range" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {Object.entries(RANGES).map(([value, { label }]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
              <SelectItem value="custom">Custom range</SelectItem>
            </SelectContent>
          </Select>
        </FieldBox>
        {draft.range === 'custom' &&
          (['from', 'to'] as const).map((key) => (
            <FieldBox key={key} id={key} label={key === 'from' ? 'From' : 'To'}>
              <Input
                id={key}
                type="datetime-local"
                required
                value={draft[key]}
                onChange={(e) => set({ [key]: e.target.value })}
              />
            </FieldBox>
          ))}
        <Button type="submit" disabled={busy}>
          {busy ? 'Searching…' : 'Search'}
        </Button>
        <Button type="button" variant="ghost" onClick={() => onSearch({ ...DEFAULT_FILTERS })}>
          Clear
        </Button>
      </div>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 2xl:grid-cols-8">
        {CHOICES.map(({ field, label, any, options }) => (
          <FieldBox key={field} id={field} label={label}>
            <Select value={draft[field] || ANY} onValueChange={(v) => set({ [field]: v === ANY ? '' : v })}>
              <SelectTrigger id={field} className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ANY}>{any}</SelectItem>
                {options.map(([value, text]) => (
                  <SelectItem key={value} value={value}>
                    {text}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </FieldBox>
        ))}
        {TEXT_FIELDS.map(({ field, label, placeholder }) => (
          <FieldBox key={field} id={field} label={label}>
            <Input
              id={field}
              maxLength={256}
              autoCapitalize="none"
              spellCheck={false}
              placeholder={placeholder}
              value={draft[field]}
              onChange={(e) => set({ [field]: e.target.value })}
            />
          </FieldBox>
        ))}
      </div>
    </form>
  )
}

function FieldBox(props: { id: string; label: string; className?: string; children: ReactNode }) {
  return (
    <div className={`grid gap-1.5 ${props.className ?? ''}`}>
      <Label htmlFor={props.id} className="text-xs text-muted-foreground">
        {props.label}
      </Label>
      {props.children}
    </div>
  )
}
