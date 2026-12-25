import type { AuditEntry } from '@/lib/api'
import { DEFAULT_FILTERS, FIELD_NAMES, FIELDS, type Filters, toUrl } from '@/lib/filters'
import { clock, shortDay, words } from '@/lib/format'

/** The actions the server records, as people would say them. */
export const ACTIONS: Record<string, string> = {
  login: 'Log in',
  logout: 'Log out',
  'events.search': 'Search events',
  'events.summary': 'View event figures',
  'audit.view': 'View audit log',
  'password.change': 'Change password',
  'sessions.end_others': 'End other sessions',
  'user.add': 'Add account',
  'user.passwd': 'Reset password',
  'alerts.view': 'View alerts',
  'alert.view': 'Open alert',
  'alert.update': 'Handle alert',
  'devices.view': 'View devices',
  'agent.download': 'Download agent',
  'agent.enroll': 'Enrol device',
  'agent.install_token': 'Make install link',
  'agent.revoke': 'Revoke certificate',
  'agent.uninstall': 'Uninstall agent',
  'agent.cancel_command': 'Cancel command',
  'agent.kill': 'Kill process',
  'agent.isolate': 'Isolate host',
  'agent.unisolate': 'Restore network',
  'agent.update': 'Update agent',
}

export const actionName = (action: string) => ACTIONS[action] ?? action

const text = (value: unknown) => (typeof value === 'string' || typeof value === 'number' ? String(value) : '')
const isSearch = (entry: AuditEntry) => entry.action === 'events.search' || entry.action === 'events.summary'

/** What was searched for, or which account was changed. */
export function describeDetail(entry: AuditEntry): string {
  const detail = entry.detail ?? {}
  if (isSearch(entry)) {
    const filters = FIELDS.filter((field) => text(detail[field])).map((field) => {
      const value = text(detail[field])
      if (field === 'q') return `“${value}”`
      return `${FIELD_NAMES[field].key}:${value}`
    })
    const [from, to] = [new Date(text(detail['from'])), new Date(text(detail['to']))]
    const period = Number.isNaN(from.getTime()) ? '' : `${shortDay(from)}, ${clock(from)} – ${shortDay(to)}, ${clock(to)}`
    return [filters.join(' ') || 'All events', period, text(detail['cursor']) && 'next page'].filter(Boolean).join(' · ')
  }
  if (entry.action === 'audit.view') {
    const action = text(detail['action'])
    const user = text(detail['user'])
    return [user && `User ${user}`, action && actionName(action)].filter(Boolean).join(' · ')
  }
  if (entry.action === 'alert.update') {
    const status = text(detail['status'])
    return [status && `Status: ${words(status)}`, detail['note'] === true && 'added a note'].filter(Boolean).join(' · ')
  }
  if (entry.action === 'agent.download') return `${words(text(detail['system']))} installer for ${text(detail['server'])}`
  if (entry.action === 'alerts.view') return words(text(detail['status']))
  return text(detail['username'])
}

/** A link that repeats the search, for seeing what a colleague was looking at. */
export function searchUrl(entry: AuditEntry): string | null {
  if (!isSearch(entry) || !entry.detail) return null
  const filters: Filters = { ...DEFAULT_FILTERS, range: 'custom', from: text(entry.detail['from']), to: text(entry.detail['to']) }
  for (const field of FIELDS) filters[field] = text(entry.detail[field])
  return `/events${toUrl(filters)}`
}

export const outcomeName = (outcome: string) => words(outcome)
