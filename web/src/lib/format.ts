import type { LogEvent } from '@/lib/api'

// The interface is in English, so dates and numbers are too, whatever the browser's
// language. The time zone is the viewer's own.
const LOCALE = 'en-GB'
const dateTime = (options: Intl.DateTimeFormatOptions) => {
  const format = new Intl.DateTimeFormat(LOCALE, options)
  return (time: number | string | Date) => format.format(new Date(time))
}

export const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
export const clock = dateTime({ hour: '2-digit', minute: '2-digit' })
export const clockSeconds = dateTime({ hour: '2-digit', minute: '2-digit', second: '2-digit' })
export const day = dateTime({ weekday: 'long', day: 'numeric', month: 'long' })
export const shortDay = dateTime({ day: 'numeric', month: 'short' })
export const full = dateTime({ dateStyle: 'full', timeStyle: 'medium' })

const numberFormat = new Intl.NumberFormat(LOCALE)
const compactFormat = new Intl.NumberFormat(LOCALE, { notation: 'compact', maximumFractionDigits: 1 })
export const number = (n: number) => numberFormat.format(n)
export const compact = (n: number) => (n < 10_000 ? number(n) : compactFormat.format(n))

/** `+18%`, or null when there is nothing to compare with. */
export function change(now: number, before: number | undefined): string | null {
  if (!before) return null
  const percent = Math.round((now / before - 1) * 100)
  return `${percent > 0 ? '+' : percent < 0 ? '−' : ''}${number(Math.abs(percent))}%`
}

export function ago(time: number, now = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - time) / 1000))
  if (seconds < 60) return 'just now'
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`
  const days = Math.floor(seconds / 86400)
  return `${days} day${days === 1 ? '' : 's'} ago`
}

/** `threat_detected_and_blocked` becomes `Threat detected and blocked`. */
const ACRONYMS: Record<string, string> = { vpn: 'VPN', wifi: 'WiFi', unifi: 'UniFi', poe: 'PoE', ip: 'IP', dns: 'DNS' }
export function words(slug: string): string {
  const text = slug
    .split('_')
    .map((word) => ACRONYMS[word] ?? word)
    .join(' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export const eventName = (event: LogEvent) =>
  event.event_type ? words(event.event_type) : event.process || (event.parse_status === 'unparsed' ? 'Unknown line' : 'Log line')

/** Firewall lines have no text of their own, only packet fields. Say what they mean. */
export function eventMessage(event: LogEvent): string {
  const { rule, rule_description, 'nf.proto': protocol, 'nf.in': input } = event.attributes
  if (rule === undefined || event.process !== 'kernel') return event.message
  const described = rule_description && rule_description !== 'no rule description' ? rule_description : rule
  return [`Rule “${described}”`, protocol, input && `in on ${input}`].filter(Boolean).join(', ')
}

/**
 * Shortens an IPv6 address to its first and last part, `2606:…:9365`, so that it fits
 * in a table. Where it is used, the full address must be available too.
 */
export function shortIp(ip: string): string {
  const parts = ip.split(':')
  return parts.length > 4 && ip.length > 18 ? `${parts[0]}:…:${parts.at(-1)}` : ip
}

/** `1.2.3.4:443` or `[::1]:443` */
export function endpoint(ip: string | null, port: number | null): string {
  if (!ip) return ''
  if (port === null) return ip
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
}

const SERVICES: Record<string, string> = {
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  123: 'NTP',
  139: 'NetBIOS',
  443: 'HTTPS',
  445: 'SMB',
  1433: 'SQL Server',
  3306: 'MySQL',
  3389: 'Remote Desktop',
  5060: 'SIP',
  5432: 'PostgreSQL',
  5900: 'VNC',
  6379: 'Redis',
  8080: 'HTTP alternative',
  8443: 'HTTPS alternative',
}
/** The service usually found on a port. A convention, not something we detected. */
export const service = (port: string): string | undefined => SERVICES[port]

const regions = new Intl.DisplayNames([LOCALE], { type: 'region' })
/** `DK` becomes `Denmark`. Unknown codes stay as they are. */
export function countryName(code: string): string {
  try {
    return regions.of(code) ?? code
  } catch {
    return code
  }
}

const LIST_NAMES: Record<string, string> = {
  spamhaus_drop: 'Spamhaus DROP',
  spamhaus_drop_v6: 'Spamhaus DROP',
  feodo: 'abuse.ch Feodo Tracker',
  cins: 'CINS Army',
  tor_exit: 'Tor exit node',
}
/** `cins,feodo` becomes `CINS Army, abuse.ch Feodo Tracker`. */
export function listNames(lists: string): string {
  const names = lists
    .split(',')
    .filter(Boolean)
    .map((list) => LIST_NAMES[list] ?? words(list))
  return [...new Set(names)].join(', ')
}

/** A Tor exit is worth knowing, but not a sign of attack the way the others are. */
export const onlyTor = (lists: string) => lists.split(',').every((list) => list === 'tor_exit')
