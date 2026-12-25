import type { Column } from '@/components/data-table'
import type { AgentCert, Device } from '@/lib/api'
import { ago, full } from '@/lib/format'
import { Activity, DeviceActions, DeviceStatus } from './device-parts'

const KINDS: Record<string, string> = {
  unifi: 'UniFi',
  macos: 'Mac agent',
  linux: 'Linux agent',
  windows: 'Windows agent',
  syslog: 'Syslog',
  unknown: 'Unrecognised',
}
const kindName = (device: Device) => KINDS[device.source_type] ?? device.source_type

/** The label shown next to a device that has a command waiting for it. Uninstall is
 *  left out: the Status column shows the whole uninstall lifecycle on its own. */
const pendingLabel = (command: string | null | undefined): string | null =>
  ({ isolate: 'isolated', unisolate: 'restoring', kill: 'killing', update: 'updating' })[command ?? ''] ?? null

/** The device columns. `certFor` maps an agent device to its certificate (for the
 *  actions menu); it returns nothing for devices that are not managed agents. */
export function deviceColumns(opts: {
  canManage: boolean
  certFor: (device: Device) => AgentCert | undefined
  onChange: () => void
}): Column<Device>[] {
  const columns: Column<Device>[] = [
    {
      id: 'status',
      header: 'Status',
      meta: { className: 'w-28' },
      cell: ({ row }) => <DeviceStatus device={row.original} cert={opts.certFor(row.original)} />,
    },
    {
      id: 'device',
      header: 'Device',
      cell: ({ row: { original: device } }) => {
        const pending = pendingLabel(opts.certFor(device)?.pending_command)
        return (
          <>
            <button type="button" className="block max-w-full truncate rounded-sm text-left font-medium" title={device.host}>
              {device.host}
            </button>
            <span className="block truncate text-muted-foreground">
              {kindName(device)}
              <span className="@3xl:hidden"> · {device.address}</span>
              {pending && <span className="text-warning"> · {pending}</span>}
              {device.update_available && !pending && (
                <span className="text-info" title={device.agent_version ? `Running build ${device.agent_version}` : undefined}>
                  {' '}
                  · update available
                </span>
              )}
            </span>
          </>
        )
      },
    },
    {
      id: 'address',
      header: 'Sends from',
      meta: { className: 'w-40 hidden @3xl:table-cell font-mono' },
      cell: ({ row: { original: device } }) => (
        <span title={`${device.address} over ${device.transport.toUpperCase()}`}>{device.address}</span>
      ),
    },
    {
      id: 'last',
      header: 'Last heard',
      meta: { className: 'w-28' },
      cell: ({ row }) => <time title={full(row.original.last_seen)}>{ago(Date.parse(row.original.last_seen))}</time>,
    },
    {
      id: 'activity',
      header: 'Last 24 hours',
      meta: { className: 'w-[9.5rem] hidden @2xl:table-cell' },
      cell: ({ row }) => <Activity hourly={row.original.hourly} />,
    },
  ]
  if (opts.canManage) {
    columns.push({
      id: 'actions',
      header: '',
      meta: { className: 'w-12' },
      cell: ({ row: { original: device } }) => {
        const cert = opts.certFor(device)
        return cert ? (
          <DeviceActions cert={cert} updateAvailable={device.update_available} onChange={opts.onChange} />
        ) : null
      },
    })
  }
  return columns
}
