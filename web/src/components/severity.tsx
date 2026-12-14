import type { Severity } from '@/lib/api'
import { cn } from '@/lib/utils'

const COLOR: Record<Severity, string> = {
  info: 'bg-info',
  low: 'bg-low',
  medium: 'bg-medium',
  high: 'bg-high',
  critical: 'bg-critical',
}

/** Always used together with the word, so nothing depends on seeing the colour. */
export function SeverityMark({ severity, className }: { severity: Severity; className?: string }) {
  return <span aria-hidden className={cn('inline-block size-2 shrink-0 rounded-[2px]', COLOR[severity], className)} />
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-2">
      <SeverityMark severity={severity} />
      <span className="capitalize">{severity}</span>
    </span>
  )
}
