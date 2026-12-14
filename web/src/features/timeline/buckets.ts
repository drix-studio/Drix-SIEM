import { SEVERITIES, type Severity, type Summary } from '@/lib/api'
import { clock, clockSeconds, shortDay } from '@/lib/format'

export interface Bucket extends Record<Severity, number> {
  /** Start, in milliseconds since 1970. */
  time: number
  total: number
}

const MINUTE = 60_000
const DAY = 24 * 60 * MINUTE

/** The server leaves out empty buckets; a chart needs all of them. */
export function fillBuckets(summary: Summary, from: number, to: number): Bucket[] {
  const step = summary.step_ms
  const known = new Map(summary.buckets.map((b) => [b.time, b.counts]))
  const buckets: Bucket[] = []
  for (let time = Math.floor(from / step) * step; time < to; time += step) {
    const counts = known.get(time) ?? []
    const [info = 0, low = 0, medium = 0, high = 0, critical = 0] = counts
    buckets.push({ time, info, low, medium, high, critical, total: info + low + medium + high + critical })
  }
  return buckets
}

/** The next round number: one significant digit. */
export function niceCeiling(n: number): number {
  for (let power = 1; ; power *= 10) {
    for (const factor of [1, 2, 3, 4, 5, 6, 8, 10]) if (n <= factor * power) return factor * power
  }
}

/**
 * Round local times to label, with at least `room` milliseconds between them.
 * Maps the start of the bucket that contains the time to its label.
 */
export function axisLabels(from: number, to: number, step: number, room: number): Map<number, string> {
  const labels = new Map<number, string>()
  const add = (time: number) => {
    // Keep clear of the edges, where half of the label would be cut off.
    if (time < from + room / 3 || time > to - room / 3) return
    const date = new Date(time)
    const midnight = date.getHours() === 0 && date.getMinutes() === 0
    labels.set(Math.floor(time / step) * step, midnight ? shortDay(time) : clock(time))
  }
  const date = new Date(from)
  date.setHours(0, 0, 0, 0)
  const interval = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720].map((m) => m * MINUTE).find((i) => i >= room)
  if (interval) {
    for (let time = date.getTime(); time <= to; time += interval) add(time)
  } else {
    const days = [1, 2, 5, 10, 30, 90, 365].find((d) => d * DAY >= room) ?? 365
    // By calendar day, because days are not always 24 hours long.
    for (; date.getTime() <= to; date.setDate(date.getDate() + days)) add(date.getTime())
  }
  return labels
}

export function describePeriod(time: number, step: number): string {
  if (step >= DAY) return shortDay(time)
  const format = step < MINUTE ? clockSeconds : clock
  return `${shortDay(time)}, ${format(time)} – ${format(time + step)}`
}

export const HIGHEST_FIRST = [...SEVERITIES].reverse()
