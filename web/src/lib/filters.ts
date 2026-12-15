import { clock, shortDay } from '@/lib/format'

/**
 * Search filters. They live in the page URL, so a search can be bookmarked,
 * shared with a teammate, and undone with the Back button.
 */

export const RANGES = {
  '15m': { label: 'Last 15 minutes', minutes: 15 },
  '1h': { label: 'Last hour', minutes: 60 },
  '24h': { label: 'Last 24 hours', minutes: 24 * 60 },
  '7d': { label: 'Last 7 days', minutes: 7 * 24 * 60 },
  '30d': { label: 'Last 30 days', minutes: 30 * 24 * 60 },
} as const

export type RelativeRange = keyof typeof RANGES

/** Everything except time. The names match the API's query parameters. */
export const FIELDS = [
  'q',
  'min_severity',
  'category',
  'action',
  'event_type',
  'ip',
  'port',
  'host',
  'user',
  'source_type',
  'parse_status',
  'country',
  'intel',
] as const

export type Field = (typeof FIELDS)[number]

/** What can be typed in the search box as `name:value`, and the label shown. */
export const FIELD_NAMES: Record<Exclude<Field, 'q'>, { key: string; label: string }> = {
  min_severity: { key: 'severity', label: 'Severity from' },
  category: { key: 'category', label: 'Category' },
  action: { key: 'action', label: 'Action' },
  event_type: { key: 'type', label: 'Event type' },
  ip: { key: 'ip', label: 'Address' },
  port: { key: 'port', label: 'Port' },
  host: { key: 'host', label: 'Host' },
  user: { key: 'user', label: 'User' },
  source_type: { key: 'source', label: 'Source type' },
  parse_status: { key: 'parsing', label: 'Parsing' },
  country: { key: 'country', label: 'Country' },
  intel: { key: 'listed', label: 'Blocklist' },
}

export interface Filters extends Record<Field, string> {
  range: RelativeRange | 'custom'
  /** ISO 8601, used when range is custom. UTC, so a shared link means the same everywhere. */
  from: string
  to: string
}

export const DEFAULT_FILTERS: Filters = {
  range: '24h',
  from: '',
  to: '',
  q: '',
  min_severity: '',
  category: '',
  action: '',
  event_type: '',
  ip: '',
  port: '',
  host: '',
  user: '',
  source_type: '',
  parse_status: '',
  country: '',
  intel: '',
}

const isRange = (value: string): value is Filters['range'] => value === 'custom' || Object.hasOwn(RANGES, value)

export function fromUrl(search: string): Filters {
  const params = new URLSearchParams(search)
  const filters = { ...DEFAULT_FILTERS }
  const range = params.get('range')
  if (range && isRange(range)) filters.range = range
  for (const key of ['from', 'to', ...FIELDS] as const) filters[key] = params.get(key) ?? ''
  return filters
}

export function toUrl(filters: Filters): string {
  const params = new URLSearchParams({ range: filters.range })
  const time = filters.range === 'custom' ? (['from', 'to'] as const) : []
  for (const key of [...time, ...FIELDS]) if (filters[key]) params.set(key, filters[key])
  return `?${params}`
}

/** Only the time range, for links that start from a clean search. */
export function timeOnly({ range, from, to }: Filters): Filters {
  return { ...DEFAULT_FILTERS, range, from, to }
}

/**
 * Builds the API query, or returns an error message for the user.
 *
 * Relative ranges are turned into fixed times here, once per search. That keeps
 * the window still while loading older pages.
 */
export function toQuery(filters: Filters, now: Date): URLSearchParams | string {
  let from: Date
  let to: Date
  if (filters.range === 'custom') {
    from = new Date(filters.from)
    to = new Date(filters.to)
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) return 'Choose both a start and an end time.'
    if (from >= to) return 'The start time must be before the end time.'
  } else {
    to = now
    from = new Date(now.getTime() - RANGES[filters.range].minutes * 60_000)
  }
  if (filters.port && !(/^\d{1,5}$/.test(filters.port) && Number(filters.port) <= 65535)) {
    return `“${filters.port}” is not a port number.`
  }
  if (filters.ip && !/^[0-9a-f.:]+$/i.test(filters.ip)) return `“${filters.ip}” is not an IP address.`
  const params = new URLSearchParams({ from: from.toISOString(), to: to.toISOString() })
  for (const key of FIELDS) {
    const value = filters[key].trim()
    if (value) params.set(key, value)
  }
  return params
}

/**
 * Splits what was typed in the search box into filters and free text:
 * `port:22 user:"anna b" failed` gives port, user, and the text "failed".
 * Unknown names stay text, so searching for `error:timeout` just works.
 */
export function parseSearch(input: string): Partial<Record<Field, string>> {
  const found: Partial<Record<Field, string>> = {}
  const text = input.replace(/(^|\s)([a-z]+):(?:"([^"]*)"|(\S+))/gi, (match, space: string, name: string, quoted, plain) => {
    const entry = Object.entries(FIELD_NAMES).find(([, { key }]) => key === name.toLowerCase())
    if (!entry) return match
    found[entry[0] as Field] = (quoted ?? plain) as string
    return space
  })
  const q = text.trim().replace(/\s+/g, ' ')
  return q ? { ...found, q } : found
}

/** A time as the value of a `datetime-local` input, in local time. */
export function toLocalInput(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  )
}

/** "Last 24 hours", or the fixed period, for example "14 Dec, 09:00 – 15 Dec, 12:00". */
export function rangeLabel({ range, from, to }: Pick<Filters, 'range' | 'from' | 'to'>): string {
  if (range !== 'custom') return RANGES[range].label
  const [start, end] = [new Date(from), new Date(to)]
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return 'Choose a period'
  const sameDay = start.toDateString() === end.toDateString()
  const year = start.getFullYear() === new Date().getFullYear() ? '' : ` ${start.getFullYear()}`
  return `${shortDay(start)}${year}, ${clock(start)} – ${sameDay ? '' : `${shortDay(end)}, `}${clock(end)}`
}

/** Back to a period that moves with the clock. */
export const LATEST: Partial<Filters> = { range: '24h', from: '', to: '' }
