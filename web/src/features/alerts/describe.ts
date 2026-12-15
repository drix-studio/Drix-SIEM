import type { Alert, AlertStatus } from '@/lib/api'
import { DEFAULT_FILTERS, type Field, type Filters, toUrl } from '@/lib/filters'
import { words } from '@/lib/format'

export const STATUS_NAMES: Record<AlertStatus, string> = {
  new: 'New',
  investigating: 'Investigating',
  resolved: 'Resolved',
  false_positive: 'False alarm',
}

/** What an alert's entity fields are called in event filters. */
const ENTITY_FIELDS: Record<string, Field> = {
  src_ip: 'ip',
  dst_ip: 'ip',
  user: 'user',
  host: 'host',
  event_type: 'event_type',
  dst_port: 'port',
  process: 'q',
  source_type: 'source_type',
}

const ENTITY_NAMES: Record<string, string> = {
  src_ip: 'Source',
  dst_ip: 'Destination',
  user: 'User',
  host: 'Host',
  event_type: 'Event type',
  dst_port: 'Port',
  process: 'Program',
  source_type: 'Source type',
  since: 'Quiet since',
}

export const entityName = (name: string) => ENTITY_NAMES[name] ?? name

/** ClickHouse writes "2026-12-15 11:29:51.080" in UTC; Safari only reads ISO 8601. */
export const utcTime = (text: string) => Date.parse(`${text.replace(' ', 'T')}Z`)

/** The entity in one line, for a table cell: "203.0.113.7", "anna on web-1". */
export function entityText(alert: Alert): string {
  return Object.entries(alert.entity)
    .filter(([name]) => name !== 'since')
    .map(([name, value]) => (name === 'event_type' ? words(value) : value))
    .join(' · ')
}

/**
 * The events behind an alert: its entity as filters, from a minute before the first
 * event to a minute after the last. Rules can match on more than the entity, so this
 * can show a few more events than the alert counted.
 */
export function eventsUrl(alert: Alert): string {
  const filters: Filters = {
    ...DEFAULT_FILTERS,
    range: 'custom',
    from: new Date(Date.parse(alert.first_seen) - 60_000).toISOString(),
    to: new Date(Math.max(Date.parse(alert.last_seen), Date.parse(alert.first_seen)) + 60_000).toISOString(),
  }
  for (const [name, value] of Object.entries(alert.entity)) {
    const field = ENTITY_FIELDS[name]
    // Two addresses cannot both be the `ip` filter; the first one wins.
    if (field && !filters[field]) filters[field] = value
  }
  return `/events${toUrl(filters)}`
}

/** For a quiet device, the events are the ones before it went quiet. */
export function deviceEventsUrl(alert: Alert): string {
  const since = alert.entity.since ? utcTime(alert.entity.since) : Date.parse(alert.first_seen)
  const filters: Filters = {
    ...DEFAULT_FILTERS,
    range: 'custom',
    from: new Date(since - 3_600_000).toISOString(),
    to: new Date(since + 60_000).toISOString(),
    host: alert.entity.host ?? '',
  }
  return `/events${toUrl(filters)}`
}

export const alertEventsUrl = (alert: Alert) => (alert.rule_id === 'device-quiet' ? deviceEventsUrl(alert) : eventsUrl(alert))
