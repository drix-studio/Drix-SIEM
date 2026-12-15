import { CircleAlertIcon } from 'lucide-react'
import type { Device } from '@/lib/api'
import { number } from '@/lib/format'

export function DeviceStatus({ device }: { device: Device }) {
  if (device.status === 'quiet') {
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-warning">
        <CircleAlertIcon aria-hidden className="size-3.5" /> Quiet
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-2 text-muted-foreground">
      <span aria-hidden className="size-2 rounded-full bg-success" /> Active
    </span>
  )
}

/** Events per hour as small bars; the hour that is going on now is last. */
export function Activity({ hourly }: { hourly: number[] }) {
  const most = Math.max(1, ...hourly)
  const total = hourly.reduce((a, b) => a + b, 0)
  return (
    <span className="flex items-center gap-2" title={`${number(total)} events in the last 24 hours`}>
      <span aria-hidden className="flex h-4 items-end gap-px">
        {hourly.map((count, i) => (
          <span
            key={i}
            className={count > 0 ? 'w-[3px] rounded-[1px] bg-bar' : 'h-px w-[3px] bg-border'}
            style={count > 0 ? { height: `${Math.max(2, Math.round((count / most) * 16))}px` } : undefined}
          />
        ))}
      </span>
      <span className="text-muted-foreground">{number(total)}</span>
    </span>
  )
}
