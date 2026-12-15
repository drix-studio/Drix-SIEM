import { InboxIcon } from 'lucide-react'
import { EmptyState } from '@/components/states'
import { Button } from '@/components/ui/button'
import { type Filters, rangeLabel } from '@/lib/filters'

/**
 * A fixed period (from a dragged chart, an audit log entry or a shared link)
 * stays put while new events keep arriving after it. Say so, or an empty page
 * looks like lost data.
 */
export function FixedPeriodEmpty({ filters, onLatest }: { filters: Filters; onLatest: () => void }) {
  return (
    <EmptyState icon={InboxIcon} title="No events in this fixed period" action={<Button onClick={onLatest}>Show the last 24 hours</Button>}>
      You are looking at {rangeLabel(filters)}. Events that arrived after it are not shown.
    </EmptyState>
  )
}
