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
  'ip',
  'host',
  'user',
  'source_type',
  'category',
  'action',
  'min_severity',
  'parse_status',
] as const

export type Field = (typeof FIELDS)[number]

export interface Filters extends Record<Field, string> {
  range: RelativeRange | 'custom'
  /** `datetime-local` values in the browser's time zone; used when range is custom. */
  from: string
  to: string
}

export const DEFAULT_FILTERS: Filters = {
  range: '1h',
  from: '',
  to: '',
  q: '',
  ip: '',
  host: '',
  user: '',
  source_type: '',
  category: '',
  action: '',
  min_severity: '',
  parse_status: '',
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
  const params = new URLSearchParams({ from: from.toISOString(), to: to.toISOString() })
  for (const key of FIELDS) {
    const value = filters[key].trim()
    if (value) params.set(key, value)
  }
  return params
}

/** A Date as the value of a `datetime-local` input, in local time. */
export function toLocalInput(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  )
}
