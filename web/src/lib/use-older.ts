import { useContext, useRef, useState } from 'react'
import { ApiError, errorText } from '@/lib/api'
import { SessionEnded } from '@/lib/use-request'

interface Page<T, C> {
  rows: T[]
  next: C | null
}

/**
 * Pages after the first one. They belong to one query and are forgotten with it.
 * `fetchPage` gets the cursor that came with the page before.
 */
export function useOlder<T, C>(
  query: URLSearchParams | null,
  firstCursor: C | null,
  fetchPage: (query: URLSearchParams, cursor: C) => Promise<Page<T, C>>,
) {
  const empty = { query, rows: [] as T[], next: null as C | null, busy: false, error: '' }
  const [stored, setStored] = useState(empty)
  const onSessionEnded = useContext(SessionEnded)
  // Guards against a second call (e.g. from scrolling) before `busy` has re-rendered;
  // two calls would share the cursor and append the same page twice.
  const inFlight = useRef(false)
  const state = stored.query === query ? stored : empty
  const cursor = state.rows.length > 0 ? state.next : firstCursor

  async function load() {
    if (!query || cursor === null || inFlight.current) return
    inFlight.current = true
    setStored({ ...state, busy: true, error: '' })
    // A late answer for a previous query must not end up in the current one.
    const update = (next: typeof empty) => setStored((now) => (now.query === query ? next : now))
    try {
      const page = await fetchPage(query, cursor)
      update({ query, rows: [...state.rows, ...page.rows], next: page.next, busy: false, error: '' })
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) onSessionEnded()
      else update({ ...state, busy: false, error: errorText(cause) })
    } finally {
      inFlight.current = false
    }
  }
  return { rows: state.rows, busy: state.busy, error: state.error, hasMore: cursor !== null, load }
}
