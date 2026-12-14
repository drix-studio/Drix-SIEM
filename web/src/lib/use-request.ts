import { createContext, useContext, useEffect, useState } from 'react'
import { ApiError, errorText } from '@/lib/api'

/** Called when the server says the session is over. */
export const SessionEnded = createContext<() => void>(() => {})

interface Result<T> {
  query: URLSearchParams | null
  data: T | null
  error: string
}

/**
 * Runs a request whenever `query` changes and drops answers that arrive late. The
 * previous data stays available while loading, so the page does not flicker.
 * Pass null for "nothing to load".
 */
export function useRequest<T>(
  run: (query: URLSearchParams, signal: AbortSignal) => Promise<T>,
  query: URLSearchParams | null,
) {
  const [result, setResult] = useState<Result<T>>({ query: null, data: null, error: '' })
  const onSessionEnded = useContext(SessionEnded)

  useEffect(() => {
    if (!query) return
    const controller = new AbortController()
    run(query, controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) setResult({ query, data, error: '' })
      },
      (error: unknown) => {
        if (controller.signal.aborted) return
        if (error instanceof ApiError && error.status === 401) onSessionEnded()
        else setResult({ query, data: null, error: errorText(error) })
      },
    )
    return () => controller.abort()
  }, [run, query, onSessionEnded])

  return { data: result.data, error: result.error, loading: query !== null && result.query !== query }
}
