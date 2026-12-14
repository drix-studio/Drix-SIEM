/** Typed access to the backend. Mirrors crates/siem-api/src/search.rs. */

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'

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

/** `1.2.3.4:443` or `[::1]:443` */
export function endpoint(ip: string | null, port: number | null): string {
  if (!ip) return ''
  if (port === null) return ip
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
}

export interface SearchResult {
  events: LogEvent[]
  next_cursor: string | null
}

export interface User {
  username: string
}

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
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

export const api = {
  me: () => request<User>('/auth/me'),
  login: (username: string, password: string) =>
    request<User>('/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  search: (params: URLSearchParams, signal: AbortSignal) =>
    request<SearchResult>(`/events?${params}`, { signal }),
}
