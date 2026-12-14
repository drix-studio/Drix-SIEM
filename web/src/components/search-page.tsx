import { useCallback, useEffect, useRef, useState } from 'react'
import { EventDetails } from '@/components/event-details'
import { EventTable } from '@/components/event-table'
import { FilterBar } from '@/components/filter-bar'
import { Button } from '@/components/ui/button'
import { ApiError, api, type LogEvent, type User } from '@/lib/api'
import { DEFAULT_FILTERS, type Field, type Filters, fromUrl, toQuery, toUrl } from '@/lib/filters'

const zone = Intl.DateTimeFormat().resolvedOptions().timeZone

interface Search {
  filters: Filters
  /** The API query, or why these filters cannot be searched for. */
  query: URLSearchParams | string
  /** Differs for every search, so repeating the same one runs it again. */
  seq: number
}

const newSearch = (filters: Filters, seq: number): Search => ({ filters, query: toQuery(filters, new Date()), seq })

export function SearchPage({ user, onLogout }: { user: User; onLogout: () => void }) {
  const [search, setSearch] = useState(() => newSearch(fromUrl(location.search), 0))
  const [events, setEvents] = useState<LogEvent[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<LogEvent | null>(null)
  const running = useRef<AbortController | null>(null)

  const load = useCallback(
    async (params: URLSearchParams, append: boolean) => {
      // A new search replaces a running one. Without this, a slow old answer could
      // arrive last and overwrite the new results.
      running.current?.abort()
      const controller = new AbortController()
      running.current = controller
      setBusy(true)
      setError('')
      try {
        const result = await api.search(params, controller.signal)
        if (controller.signal.aborted) return
        setEvents((old) => (append ? [...old, ...result.events] : result.events))
        setCursor(result.next_cursor)
      } catch (cause) {
        if (controller.signal.aborted) return
        if (cause instanceof ApiError && cause.status === 401) return onLogout()
        setError(cause instanceof Error ? cause.message : String(cause))
        if (!append) {
          setEvents([])
          setCursor(null)
        }
      }
      setBusy(false)
    },
    [onLogout],
  )

  useEffect(() => {
    if (typeof search.query === 'string') return
    void load(search.query, false)
    return () => running.current?.abort()
  }, [search, load])

  useEffect(() => {
    const onBack = () => setSearch((s) => newSearch(fromUrl(location.search), s.seq + 1))
    window.addEventListener('popstate', onBack)
    return () => window.removeEventListener('popstate', onBack)
  }, [])

  function start(filters: Filters) {
    const url = toUrl(filters)
    if (url !== location.search) history.pushState(null, '', url)
    setSelected(null)
    setSearch((s) => newSearch(filters, s.seq + 1))
  }

  /** Keeps the time range and drops the other filters. */
  function pivot(field: Field, value: string) {
    const { range, from, to } = search.filters
    start({ ...DEFAULT_FILTERS, range, from, to, [field]: value })
  }

  function loadOlder() {
    if (typeof search.query === 'string' || !cursor) return
    const params = new URLSearchParams(search.query)
    params.set('cursor', cursor)
    void load(params, true)
  }

  async function logout() {
    try {
      await api.logout()
    } catch (cause) {
      if (!(cause instanceof ApiError && cause.status === 401)) {
        // Do not pretend: the session is still valid on the server.
        setError(`Could not log out. ${cause instanceof Error ? cause.message : ''}`)
        return
      }
    }
    onLogout()
  }

  const invalid = typeof search.query === 'string' ? search.query : ''
  const problem = invalid || error
  const searching = busy && !invalid

  return (
    <div className="flex min-h-svh flex-col">
      <header className="flex items-center justify-between border-b px-4 py-2">
        <h1 className="font-semibold">SIEM</h1>
        <div className="flex items-center gap-3 text-sm">
          <span className="text-muted-foreground">{user.username}</span>
          <Button size="sm" variant="outline" onClick={logout}>
            Log out
          </Button>
        </div>
      </header>
      <main className="flex min-h-0 flex-1 flex-col">
        {/* The key resets unsaved edits when a search is started from elsewhere. */}
        <FilterBar key={search.seq} applied={search.filters} busy={searching} onSearch={start} />
        <p aria-live="polite" className="px-4 py-2 text-xs text-muted-foreground">
          {searching
            ? 'Searching…'
            : !problem &&
              `${events.length} event${events.length === 1 ? '' : 's'}${cursor ? ' shown, older ones available' : ''}. Newest first, times in ${zone}.`}
        </p>
        {problem && (
          <p role="alert" className="px-4 pb-2 text-sm text-destructive">
            {problem}
          </p>
        )}
        {events.length > 0 && !invalid ? (
          <div className={`px-2 ${searching ? 'opacity-60' : ''}`}>
            <EventTable events={events} onOpen={setSelected} />
          </div>
        ) : (
          !searching &&
          !problem && (
            <div className="p-8 text-center">
              <p className="font-medium">No events match this search.</p>
              <p className="mt-1 text-sm text-muted-foreground">Try a longer time range or fewer filters.</p>
            </div>
          )
        )}
        {cursor && !invalid && (
          <div className="p-4 text-center">
            <Button variant="outline" disabled={busy} onClick={loadOlder}>
              Load older events
            </Button>
          </div>
        )}
      </main>
      <EventDetails event={selected} onClose={() => setSelected(null)} onPivot={pivot} />
    </div>
  )
}
