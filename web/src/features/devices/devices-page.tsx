import { MonitorSmartphoneIcon, PlusIcon, RotateCwIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { DataTable } from '@/components/data-table'
import { PageHeader } from '@/components/page-header'
import { Panel } from '@/components/panel'
import { EmptyState, ErrorState, RowsSkeleton } from '@/components/states'
import { Button } from '@/components/ui/button'
import { api, type Device } from '@/lib/api'
import { DEFAULT_FILTERS, toUrl } from '@/lib/filters'
import { number } from '@/lib/format'
import { navigate } from '@/lib/router'
import { useCan } from '@/lib/auth'
import { useRequest } from '@/lib/use-request'
import type { AgentCert } from '@/lib/api'
import { AddDevice } from './add-device'
import { deviceColumns } from './device-columns'

export default function DevicesPage() {
  const [query, setQuery] = useState(() => new URLSearchParams())
  const refresh = () => setQuery(new URLSearchParams())
  const { data, error, loading } = useRequest(api.devices, query)
  const [adding, setAdding] = useState(false)
  const canManage = useCan()('manage_devices')
  // Agent certificates, so managed agents can be uninstalled or revoked. Only loaded
  // for operators who may manage devices; the endpoint requires that permission too.
  const { data: certs } = useRequest(canManage ? api.agentCerts : empty, query)
  // For an agent device, its certificate: prefer one still valid, else the newest.
  const certFor = useMemo(() => {
    const byName = new Map<string, AgentCert>()
    for (const cert of certs ?? []) {
      const kept = byName.get(cert.name)
      if (!kept || (kept.revoked && !cert.revoked) || (kept.revoked === cert.revoked && cert.issued_at > kept.issued_at)) {
        byName.set(cert.name, cert)
      }
    }
    return (device: Device) => (device.agent ? byName.get(device.host) : undefined)
  }, [certs])
  const columns = useMemo(() => deviceColumns({ canManage, certFor, onChange: refresh }), [canManage, certFor])
  // Quiet devices first: they are the ones that need a look.
  const devices = useMemo(() => [...(data ?? [])].sort((a, b) => Number(b.status === 'quiet') - Number(a.status === 'quiet')), [data])
  const quiet = devices.filter((d) => d.status === 'quiet').length
  return (
    <>
      <PageHeader title="Devices">
        <div className="flex flex-wrap items-center gap-2">
          {canManage && (
            <Button onClick={() => setAdding(true)}>
              <PlusIcon aria-hidden /> Add a device
            </Button>
          )}
          <Button variant="outline" size="icon" aria-label="Refresh" disabled={loading} onClick={refresh}>
            <RotateCwIcon aria-hidden className={loading ? 'animate-spin' : ''} />
          </Button>
        </div>
      </PageHeader>
      <p className="text-muted-foreground">
        Everything that sent logs in the last 90 days
        {data && `: ${number(devices.length)} devices, ${quiet === 0 ? 'none' : number(quiet)} quiet`}. An agent is quiet after 45 minutes
        without a word, other devices after 2 hours if they normally log every hour. Quiet devices raise an alert.
      </p>
      {error ? (
        <ErrorState message={error} onRetry={refresh} />
      ) : (
        <Panel className={`transition-opacity ${loading && data ? 'opacity-60' : ''}`}>
          {!data && <RowsSkeleton rows={6} />}
          {devices.length > 0 && <DataTable label="Devices" columns={columns} rows={devices} rowId={deviceId} onOpen={openEvents} />}
          {data && devices.length === 0 && (
            <EmptyState
              icon={MonitorSmartphoneIcon}
              title="No devices yet"
              action={
                canManage ? (
                  <Button variant="outline" onClick={() => setAdding(true)}>
                    Add a device
                  </Button>
                ) : undefined
              }
            >
              Devices appear here as soon as they send their first log line.
            </EmptyState>
          )}
        </Panel>
      )}
      <AddDevice open={adding} onOpenChange={setAdding} />
    </>
  )
}

/** A fetcher that yields no certificates, for operators who may not manage devices. */
const empty = (_query: URLSearchParams, _signal: AbortSignal) => Promise.resolve<AgentCert[]>([])

const deviceId = (device: Device) => device.host

function openEvents(device: Device) {
  navigate(`/events${toUrl({ ...DEFAULT_FILTERS, range: '24h', host: device.host })}`)
}
