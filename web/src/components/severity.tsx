import type { Severity } from '@/lib/api'

/** The word is always shown next to the colour, so nothing depends on colour alone. */
const DOT: Record<Severity, string> = {
  info: 'bg-zinc-400 dark:bg-zinc-500',
  low: 'bg-sky-500',
  medium: 'bg-amber-500',
  high: 'bg-orange-600',
  critical: 'bg-red-600',
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  const strong = severity === 'high' || severity === 'critical'
  return (
    <span className={`inline-flex items-center gap-1.5 ${strong ? 'font-semibold' : ''}`}>
      <span aria-hidden className={`size-2 shrink-0 rounded-full ${DOT[severity]}`} />
      {severity}
    </span>
  )
}
