/** Typed access to the backend. Mirrors the handlers in crates/siem-api/src. */

/** Lowest first, like the `counts` in a summary. */
export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const
export type Severity = (typeof SEVERITIES)[number]

export interface LogEvent {
  event_id: string
  timestamp: string
  ingested_at: string
  sender_ip: string | null
  transport: string
  host: string
  source_type: string
  event_category: string
  event_type: string
  severity: Severity
  src_ip: string | null
  src_port: number | null
  dst_ip: string | null
  dst_port: number | null
  user: string
  process: string
  action: string
  outcome: string
  message: string
  raw: string
  parse_status: 'parsed' | 'partial' | 'unparsed'
  tags: string[]
  attributes: Record<string, string>
  /** Two-letter country codes; '' for private and unknown addresses. */
  src_country: string
  dst_country: string
  /** Blocklists the address is on, comma-separated; '' for none. */
  src_lists: string
  dst_lists: string
}

export interface SearchResult {
  events: LogEvent[]
  next_cursor: string | null
}

export interface Figures {
  total: number
  blocked: number
  high: number
  hosts: number
  unrecognised: number
  /** With an address on a blocklist; the same events as the filter intel=listed. */
  listed: number
}

export interface FacetValue {
  value: string
  events: number
  last_seen: number
  /** For a blocklisted address: the lists it is on. */
  note?: string
}

export interface Summary {
  step_ms: number
  /** Buckets without events are missing. `counts` follows the order of SEVERITIES. */
  buckets: { time: number; counts: number[] }[]
  figures: Figures
  previous: Figures | null
  facets: Partial<Record<string, FacetValue[]>>
}

export interface AuditEntry {
  id: number
  at: string
  username: string
  ip: string
  action: string
  outcome: string
  detail: Record<string, unknown> | null
}

export interface AuditPage {
  entries: AuditEntry[]
  next_before: number | null
}

export interface SessionInfo {
  created_at: string
  last_seen: string
  current: boolean
}

export const PERMISSIONS = [
  'view_events',
  'view_alerts',
  'handle_alerts',
  'view_devices',
  'manage_devices',
  'view_audit',
  'manage_users',
  'manage_settings',
] as const
export type Permission = (typeof PERMISSIONS)[number]

export interface User {
  username: string
  permissions: Permission[]
}

export interface AdminUser {
  username: string
  /** This account's own permissions. */
  permissions: Permission[]
  created_at: string
  /** True for the signed-in account (cannot delete itself or change its own permissions). */
  you: boolean
}
export interface AdminRole {
  id: number
  name: string
  permissions: Permission[]
  /** Built-in roles cannot be edited or deleted. */
  builtin: boolean
}
export interface AdminOverview {
  users: AdminUser[]
  roles: AdminRole[]
  permissions: { name: Permission; label: string }[]
}

export const ALERT_STATUSES = ['new', 'investigating', 'resolved', 'false_positive'] as const
export type AlertStatus = (typeof ALERT_STATUSES)[number]

export interface Alert {
  alert_id: string
  rule_id: string
  rule_name: string
  severity: Severity
  summary: string
  /** What it means and what to do, from the rule. */
  description: string
  /** What it is about, for example { src_ip: '203.0.113.7' }. */
  entity: Record<string, string>
  first_seen: string
  last_seen: string
  hits: number
  event_ids: string[]
  mitre: string[]
  status: AlertStatus
  status_by: string | null
  status_at: string | null
}

export interface AlertList {
  alerts: Alert[]
  counts: Record<AlertStatus, number>
}

export interface AlertActivity {
  at: string
  username: string
  status: AlertStatus | null
  note: string
}

export interface AlertDetail {
  alert: Alert
  activity: AlertActivity[]
}

export interface Device {
  host: string
  source_type: string
  address: string
  transport: string
  first_seen: string
  last_seen: string
  status: 'active' | 'quiet'
  agent: boolean
  events_24h: number
  /** Events in each of the last 24 hours, oldest first. */
  hourly: number[]
  /** For an agent, the short id of the build it reports running. Null otherwise. */
  agent_version: string | null
  /** True when the agent's build is behind the one the SIEM would install now. */
  update_available: boolean
}

/** An issued agent certificate, as the Devices page manages it. */
export interface AgentCert {
  serial: string
  /** The device name (the host the agent reports as). */
  name: string
  issued_at: string
  issued_by: string
  revoked: boolean
  revoked_at: string | null
  revoked_by: string | null
  /** The device's uninstall key, for the local `--uninstall`. */
  uninstall_key: string | null
  /** The command waiting for this agent ("uninstall"), if any. */
  pending_command: string | null
  /** The agent's lifecycle: active, uninstalling (asked, not yet confirmed),
   *  uninstalled (the agent reported back) or revoked. */
  status: 'active' | 'uninstalling' | 'uninstalled' | 'revoked'
  /** Why it was uninstalled, who asked, when, and when the agent confirmed. Null
   *  until an uninstall is requested. */
  uninstall_reason: string | null
  uninstall_requested_by: string | null
  uninstall_requested_at: string | null
  uninstall_confirmed_at: string | null
}

export interface IntelSource {
  /** A blocklist, or "geo" for the country data. */
  name: string
  category: string
  networks: number
  /** UTC, "2026-12-15 11:54:11". */
  loaded_at: string
}

/** Source countries of matching events, for the attack map. */
export interface Geo {
  /** False when the geo dictionary is not loaded (threat intelligence is off). */
  available: boolean
  countries: { country: string; events: number; high: number }[]
}

export interface AgentInfo {
  /** Names and addresses in the collector's certificate. */
  servers: string[]
  port: number
  systems: ('linux' | 'macos' | 'windows')[]
}

export const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error))

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    // The server writes messages in lower case; they are shown as sentences.
    super(message.charAt(0).toUpperCase() + message.slice(1))
    this.status = status
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, {
      ...init,
      // The server refuses state-changing requests without this header. Other
      // websites cannot send it, which blocks cross-site request forgery.
      headers: { 'x-siem-request': '1', ...init.headers },
    })
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error
    throw new ApiError(0, 'Cannot reach the server. Check that the API is running.')
  }
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => null)
    const message =
      body && typeof body === 'object' && 'error' in body ? String(body.error) : `HTTP ${response.status}`
    throw new ApiError(response.status, message)
  }
  // Some handlers answer with no body (204 No Content, or 201 Created). Reading
  // the text first and only parsing when there is something avoids a JSON error
  // on an empty but successful response.
  const text = await response.text()
  return (text ? JSON.parse(text) : undefined) as T
}

const post = (body: unknown): RequestInit => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})

export const api = {
  me: () => request<User>('/auth/me'),
  login: (username: string, password: string) =>
    request<User>('/auth/login', post({ username, password })),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  search: (params: URLSearchParams, signal?: AbortSignal) =>
    request<SearchResult>(`/events?${params}`, { signal }),
  summary: (params: URLSearchParams, signal: AbortSignal) =>
    request<Summary>(`/events/summary?${params}`, { signal }),
  geo: (params: URLSearchParams, signal: AbortSignal) => request<Geo>(`/events/geo?${params}`, { signal }),
  audit: (params: URLSearchParams, signal?: AbortSignal) => request<AuditPage>(`/audit?${params}`, { signal }),
  sessions: (_query: URLSearchParams, signal: AbortSignal) => request<SessionInfo[]>('/account/sessions', { signal }),
  endOtherSessions: () => request<{ ended: number }>('/account/sessions/end-others', post({})),
  changePassword: (current: string, next: string) => request<void>('/account/password', post({ current, new: next })),
  alerts: (params: URLSearchParams, signal?: AbortSignal) => request<AlertList>(`/alerts?${params}`, { signal }),
  alert: (id: string, signal?: AbortSignal) => request<AlertDetail>(`/alerts/${encodeURIComponent(id)}`, { signal }),
  changeAlert: (id: string, change: { status?: AlertStatus; note?: string }) =>
    request<AlertDetail>(`/alerts/${encodeURIComponent(id)}`, post(change)),
  devices: (_query: URLSearchParams, signal: AbortSignal) => request<Device[]>('/devices', { signal }),
  intel: (_query: URLSearchParams, signal: AbortSignal) => request<IntelSource[]>('/intel', { signal }),
  agentInfo: (_query: URLSearchParams, signal: AbortSignal) => request<AgentInfo>('/agent', { signal }),
  agentCerts: (_query: URLSearchParams, signal: AbortSignal) => request<AgentCert[]>('/agent/certs', { signal }),
  /** Tells the agent to uninstall itself, and revokes its certificate. The optional
   *  reason is recorded and shown on the device afterwards. */
  uninstallAgent: (serial: string, reason: string) =>
    request<void>(`/agent/certs/${encodeURIComponent(serial)}/uninstall`, post({ reason })),
  /** Tells the agent to replace its own binary with the latest build and restart. */
  updateAgent: (serial: string) =>
    request<void>(`/agent/certs/${encodeURIComponent(serial)}/update`, post({})),
  /** Clears a pending uninstall before the agent has acted on it. */
  cancelAgentCommand: (serial: string) =>
    request<void>(`/agent/certs/${encodeURIComponent(serial)}/cancel-command`, post({})),

  killProcess: (serial: string, pid: number) =>
    request<void>(`/agent/certs/${encodeURIComponent(serial)}/kill`, post({ pid })),

  isolateAgent: (serial: string) =>
    request<void>(`/agent/certs/${encodeURIComponent(serial)}/isolate`, post({})),

  unisolateAgent: (serial: string) =>
    request<void>(`/agent/certs/${encodeURIComponent(serial)}/unisolate`, post({})),
  /** Revokes an agent's certificate without asking it to uninstall. */
  revokeAgent: (serial: string) =>
    request<void>(`/agent/certs/${encodeURIComponent(serial)}/revoke`, post({})),
  /** A plain link: the browser downloads the file itself. */
  installerUrl: (system: 'linux' | 'macos' | 'windows', server: string, name: string) =>
    `/api/agent/installer?${new URLSearchParams({ system, server, name })}`,
  /** Mints a one-time token so an endpoint can fetch its installer with curl. */
  installToken: (system: 'linux' | 'macos' | 'windows', server: string, name: string) =>
    request<{ token: string; expires_at: string }>('/agent/install-token', post({ system, server, name })),
  admin: (_query: URLSearchParams, signal: AbortSignal) => request<AdminOverview>('/admin', { signal }),
  createUser: (username: string, password: string, permissions: Permission[]) =>
    request<void>('/admin/users', post({ username, password, permissions })),
  setUserPermissions: (username: string, permissions: Permission[]) =>
    request<void>(`/admin/users/${encodeURIComponent(username)}`, { ...post({ permissions }), method: 'PATCH' }),
  deleteUser: (username: string) =>
    request<void>(`/admin/users/${encodeURIComponent(username)}`, { method: 'DELETE', headers: { 'x-siem-request': '1' } }),
  createRole: (name: string, permissions: Permission[]) => request<void>('/admin/roles', post({ name, permissions })),
  updateRole: (id: number, name: string, permissions: Permission[]) =>
    request<void>(`/admin/roles/${id}`, { ...post({ name, permissions }), method: 'PATCH' }),
  deleteRole: (id: number) =>
    request<void>(`/admin/roles/${id}`, { method: 'DELETE', headers: { 'x-siem-request': '1' } }),
}
