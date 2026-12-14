import { useMemo, useState } from 'react'
import { type Filters, fromUrl, toQuery } from '@/lib/filters'
import { useSearch } from '@/lib/router'

/**
 * Turns the page URL into filters and an API query. The query is a new object when
 * the URL changes or `refresh` is called, and only then. `adjust` must be a stable
 * function; it can drop filters the page does not use.
 */
export function useQuery(adjust?: (filters: Filters) => Filters) {
  const search = useSearch()
  // The moment that "last hour" counts back from.
  const [now, setNow] = useState(() => ({ search, time: new Date() }))
  if (now.search !== search) setNow({ search, time: new Date() })
  return useMemo(() => {
    const filters = fromUrl(search)
    const query = toQuery(adjust ? adjust(filters) : filters, now.time)
    return {
      filters,
      query: typeof query === 'string' ? null : query,
      problem: typeof query === 'string' ? query : '',
      refresh: () => setNow({ search, time: new Date() }),
    }
  }, [search, now, adjust])
}

/** The period a query covers, in milliseconds since 1970. */
export const queryTime = (query: URLSearchParams) => ({
  from: Date.parse(query.get('from') ?? ''),
  to: Date.parse(query.get('to') ?? ''),
})
