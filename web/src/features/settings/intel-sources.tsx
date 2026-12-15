import { useState } from 'react'
import { type Column, DataTable } from '@/components/data-table'
import { Panel } from '@/components/panel'
import { ErrorState, RowsSkeleton } from '@/components/states'
import { api, type IntelSource } from '@/lib/api'
import { ago, full, listNames, number, words } from '@/lib/format'
import { useRequest } from '@/lib/use-request'

const WHAT: Record<string, string> = {
  country: 'Country of each address',
  malicious: 'Hijacked networks run by criminals',
  botnet: 'Command servers of banking malware',
  scanner: 'Addresses that scan and attack',
  tor: 'Exits of the Tor anonymity network',
}

/** DB-IP is refreshed monthly, the lists every 6 hours; older than this is a problem. */
const STALE_HOURS: Record<string, number> = { geo: 40 * 24 }
const loadedAt = (source: IntelSource) => Date.parse(`${source.loaded_at.replace(' ', 'T')}Z`)
const stale = (source: IntelSource) => Date.now() - loadedAt(source) > (STALE_HOURS[source.name] ?? 24) * 3_600_000

const COLUMNS: Column<IntelSource>[] = [
  {
    id: 'source',
    header: 'Source',
    cell: ({ row: { original: source } }) => (
      <>
        <span className="block truncate font-medium">{source.name === 'geo' ? 'DB-IP Lite' : listNames(source.name)}</span>
        <span className="block truncate text-muted-foreground">{WHAT[source.category] ?? words(source.category)}</span>
      </>
    ),
  },
  {
    id: 'networks',
    header: 'Networks',
    meta: { className: 'w-24 text-right' },
    cell: ({ row }) => number(row.original.networks),
  },
  {
    id: 'updated',
    header: 'Updated',
    meta: { className: 'w-32' },
    cell: ({ row: { original: source } }) => (
      <time title={full(loadedAt(source))} className={stale(source) ? 'font-medium text-warning' : undefined}>
        {ago(loadedAt(source))}
      </time>
    ),
  },
]

export function IntelSources() {
  const [query] = useState(() => new URLSearchParams())
  const { data, error } = useRequest(api.intel, query)
  const sources = [...(data ?? [])].sort((a, b) => Number(b.name === 'geo') - Number(a.name === 'geo') || a.name.localeCompare(b.name))
  return (
    <Panel>
      {error && (
        <div className="p-4">
          <ErrorState message={error} />
        </div>
      )}
      {!data && !error && <RowsSkeleton rows={4} />}
      {data && sources.length === 0 && (
        <p className="p-4 text-xs text-muted-foreground">
          Nothing downloaded yet. The detection service fetches the data when it starts, if this server can reach the internet.
        </p>
      )}
      {sources.length > 0 && <DataTable label="Threat intelligence sources" columns={COLUMNS} rows={sources} rowId={(s) => s.name} />}
      <p className="border-t px-4 py-3 text-xs text-muted-foreground">
        IP geolocation by{' '}
        <a href="https://db-ip.com" target="_blank" rel="noreferrer noopener" className="underline underline-offset-2">
          DB-IP
        </a>
        , licensed under CC BY 4.0. Blocklists from Spamhaus, abuse.ch, CINS Army and the Tor Project.
      </p>
    </Panel>
  )
}
