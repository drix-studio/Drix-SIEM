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
}

export interface FacetValue {
  value: string
  events: number
  last_seen: number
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

export interface User {
  username: string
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
  return (response.status === 204 ? undefined : await response.json()) as T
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
  audit: (params: URLSearchParams, signal?: AbortSignal) => request<AuditPage>(`/audit?${params}`, { signal }),
  sessions: (_query: URLSearchParams, signal: AbortSignal) => request<SessionInfo[]>('/account/sessions', { signal }),
  endOtherSessions: () => request<{ ended: number }>('/account/sessions/end-others', post({})),
  changePassword: (current: string, next: string) => request<void>('/account/password', post({ current, new: next })),
}
