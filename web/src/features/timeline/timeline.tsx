import { type KeyboardEvent, type RefObject, useEffect, useId, useMemo, useRef, useState } from 'react'
import { Bar, BarChart, type BarShapeProps, CartesianGrid, type MouseHandlerDataParam, XAxis, YAxis } from 'recharts'
import { SeverityMark } from '@/components/severity'
import { type ChartConfig, ChartContainer, ChartTooltip } from '@/components/ui/chart'
import type { Severity, Summary } from '@/lib/api'
import { compact, number } from '@/lib/format'
import { axisLabels, type Bucket, describePeriod, fillBuckets, HIGHEST_FIRST, niceCeiling } from './buckets'

/**
 * Events over time. The columns show everything; below them every serious severity
 * has a lane of its own with its own scale. In a single stacked chart, two critical
 * events would be invisible next to two thousand harmless ones.
 *
 * Click a column, or drag across several, to look at just that period.
 */

const LANES: Severity[] = ['critical', 'high', 'medium']
const NO_MARGIN = { top: 0, right: 0, bottom: 0, left: 0 }
const CONFIG: ChartConfig = {}

interface Props {
  summary: Summary
  from: number
  to: number
  onSelect: (from: number, to: number) => void
  height?: number
}

export function Timeline({ summary, from, to, onSelect, height = 144 }: Props) {
  const sync = useId()
  const plot = useRef<HTMLDivElement>(null)
  const width = useWidth(plot)
  const [drag, setDrag] = useState<{ start: number; end: number } | null>(null)
  /** The column the tooltip is on; the arrow keys move it too. */
  const activeRef = useRef<Bucket | null>(null)

  const buckets = useMemo(() => fillBuckets(summary, from, to), [summary, from, to])
  const labels = useMemo(
    () => axisLabels(from, to, summary.step_ms, ((to - from) / Math.max(width, 1)) * 72),
    [from, to, summary.step_ms, width],
  )
  const top = niceCeiling(Math.max(1, ...buckets.map((b) => b.total)))
  const index = (state: MouseHandlerDataParam) => {
    const i = Number(state.activeTooltipIndex ?? Number.NaN)
    return Number.isInteger(i) ? i : null
  }
  const open = (a: number, b: number) => {
    const first = buckets[Math.min(a, b)]
    const last = buckets[Math.max(a, b)]
    if (first && last) onSelect(Math.max(first.time, from), Math.min(last.time + summary.step_ms, to))
  }

  // A drag that ends outside the chart is cancelled. `mouseup` reaches the window
  // after the chart; `pointerup` would come first and cancel every drag.
  useEffect(() => {
    const cancel = () => setDrag(null)
    window.addEventListener('mouseup', cancel)
    return () => window.removeEventListener('mouseup', cancel)
  }, [])

  const handlers = {
    data: buckets,
    margin: NO_MARGIN,
    syncId: sync,
    barCategoryGap: buckets.length > 80 ? 1 : 2,
    onMouseDown: (state: MouseHandlerDataParam) => {
      const i = index(state)
      if (i !== null) setDrag({ start: i, end: i })
    },
    onMouseMove: (state: MouseHandlerDataParam) => {
      const i = index(state)
      if (i !== null) setDrag((d) => (d && d.end !== i ? { ...d, end: i } : d))
    },
    onMouseUp: (state: MouseHandlerDataParam) => {
      if (drag) open(drag.start, index(state) ?? drag.end)
    },
  }
  const onKeyDown = (event: KeyboardEvent) => {
    const i = activeRef.current ? buckets.indexOf(activeRef.current) : -1
    if (event.key === 'Enter' && i >= 0) open(i, i)
  }
  /** While dragging, columns outside the selection step back. */
  const opacity = (i: number) => (drag && (i < Math.min(drag.start, drag.end) || i > Math.max(drag.start, drag.end)) ? 0.3 : 1)

  return (
    <div className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 px-4 pt-5 pb-3 text-xs sm:grid-cols-[8rem_minmax(0,1fr)]">
      <div className="relative" style={{ height }}>
        {/* Each number is centred on the line it belongs to. */}
        <span className="absolute top-0 -translate-y-1/2">All events</span>
        <span className="absolute top-0 right-0 -translate-y-1/2 text-muted-foreground">{compact(top)}</span>
        {top % 2 === 0 && <span className="absolute top-1/2 right-0 -translate-y-1/2 text-muted-foreground">{compact(top / 2)}</span>}
      </div>
      <div ref={plot} className="cursor-crosshair border-t select-none" onKeyDown={onKeyDown}>
        <ChartContainer config={CONFIG} className="aspect-auto w-full" style={{ height }}>
          <BarChart
            {...handlers}
            title="Events over time"
            desc="Use the arrow keys to move between columns and Enter to open the period."
          >
            <CartesianGrid vertical={false} horizontalValues={top % 2 === 0 ? [top / 2] : []} />
            <XAxis hide dataKey="time" />
            <YAxis hide domain={[0, top]} />
            <ChartTooltip
              isAnimationActive={false}
              cursor={{ className: 'fill-muted' }}
              content={({ active: shown, payload }) => (
                <Readout bucket={shown ? (payload?.[0]?.payload as Bucket | undefined) : undefined} step={summary.step_ms} activeRef={activeRef} />
              )}
            />
            <Bar
              dataKey="total"
              isAnimationActive={false}
              maxBarSize={24}
              minPointSize={(value) => (value ? 2 : 0)}
              shape={(props: BarShapeProps) => <Column {...props} className="fill-bar" opacity={opacity(props.index)} />}
            />
          </BarChart>
        </ChartContainer>
      </div>
      {LANES.map((severity) => {
        const total = buckets.reduce((sum, b) => sum + b[severity], 0)
        return (
          <div key={severity} className="col-span-2 grid grid-cols-subgrid border-t">
            <div className={`flex h-6 items-center gap-2 ${total === 0 ? 'text-muted-foreground' : ''}`}>
              <SeverityMark severity={severity} className={total === 0 ? 'opacity-40' : ''} />
              <span className="capitalize">{severity}</span>
              <span className="ml-auto">{compact(total)}</span>
            </div>
            <ChartContainer config={CONFIG} className="aspect-auto h-6 w-full cursor-crosshair select-none">
              <BarChart {...handlers} accessibilityLayer={false}>
                <XAxis hide dataKey="time" />
                <YAxis hide domain={[0, 'dataMax']} />
                <ChartTooltip isAnimationActive={false} cursor={{ className: 'fill-muted' }} content={() => null} />
                <Bar
                  dataKey={severity}
                  isAnimationActive={false}
                  maxBarSize={24}
                  minPointSize={(value) => (value ? 10 : 0)}
                  shape={(props: BarShapeProps) => (
                    // Never thinner than 4px: a single event must be easy to spot.
                    <Column {...props} minWidth={4} inset={4} fill={`var(--${severity})`} opacity={opacity(props.index)} />
                  )}
                />
              </BarChart>
            </ChartContainer>
          </div>
        )
      })}
      <div className="col-span-2 grid grid-cols-subgrid border-t" aria-hidden>
        <div className="relative col-start-2 h-6 text-muted-foreground">
        {[...labels].map(([time, label]) => (
          <span
            key={time}
            className="absolute top-1.5 -translate-x-1/2 whitespace-nowrap"
            style={{ left: `${(((time - (buckets[0]?.time ?? time)) / summary.step_ms + 0.5) / buckets.length) * 100}%` }}
          >
            {label}
          </span>
        ))}
        </div>
      </div>
    </div>
  )
}

interface ColumnProps extends BarShapeProps {
  minWidth?: number
  /** Space kept free above a full-height column. */
  inset?: number
}

function Column({ x, y, width, height, minWidth = 1, inset = 0, fill, className, opacity }: ColumnProps) {
  const [left, top, w, h] = [x, y, width, height].map(Number) as [number, number, number, number]
  if (!h) return null
  const shown = Math.max(w, minWidth)
  const free = Math.min(inset, h - 2)
  return (
    <rect
      x={left - (shown - w) / 2}
      y={top + free}
      width={shown}
      height={h - free}
      rx={Math.min(1.5, shown / 3)}
      fill={className ? undefined : fill}
      className={className}
      opacity={opacity}
    />
  )
}

function Readout(props: { bucket?: Bucket; step: number; activeRef: RefObject<Bucket | null> }) {
  const { bucket, step, activeRef } = props
  useEffect(() => {
    activeRef.current = bucket ?? null
  }, [bucket, activeRef])
  if (!bucket) return null
  return (
    <div className="w-44 rounded-md border bg-popover p-2.5 text-xs shadow-md">
      <p className="text-muted-foreground">{describePeriod(bucket.time, step)}</p>
      <p className="mt-1 font-medium">
        {number(bucket.total)} {bucket.total === 1 ? 'event' : 'events'}
      </p>
      {HIGHEST_FIRST.filter((severity) => bucket[severity] > 0).map((severity) => (
        <p key={severity} className="flex items-center gap-2">
          <SeverityMark severity={severity} />
          <span className="text-muted-foreground capitalize">{severity}</span>
          <span className="ml-auto">{number(bucket[severity])}</span>
        </p>
      ))}
    </div>
  )
}

function useWidth(element: RefObject<HTMLElement | null>): number {
  const [width, setWidth] = useState(800)
  useEffect(() => {
    if (!element.current) return
    const observer = new ResizeObserver(([entry]) => setWidth(entry?.contentRect.width ?? 800))
    observer.observe(element.current)
    return () => observer.disconnect()
  }, [element])
  return width
}
