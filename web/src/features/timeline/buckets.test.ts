import { describe, expect, it } from 'vitest'
import type { Summary } from '@/lib/api'
import { axisLabels, fillBuckets, niceCeiling } from './buckets'

const HOUR = 3_600_000
const noon = new Date(2026, 11, 14, 12).getTime()

describe('timeline buckets', () => {
  it('fills the gaps and adds up severities', () => {
    const summary = { step_ms: HOUR, buckets: [{ time: noon, counts: [1, 2, 0, 0, 4] }] } as unknown as Summary
    const buckets = fillBuckets(summary, noon - HOUR + 1, noon + 2 * HOUR)
    expect(buckets.map((b) => b.total)).toEqual([0, 7, 0])
    expect(buckets[1]).toMatchObject({ info: 1, low: 2, critical: 4 })
  })

  it('rounds the axis up to one digit', () => {
    expect([1, 3, 7, 11, 262, 1000, 8001].map(niceCeiling)).toEqual([1, 3, 8, 20, 300, 1000, 10000])
  })

  it('labels round local times and midnight with the date', () => {
    const labels = axisLabels(noon - 24 * HOUR, noon, HOUR, 3.5 * HOUR)
    expect([...labels.values()]).toEqual(['18:00', '14 Dec', '06:00'])
  })

  it('never returns labels closer than asked', () => {
    for (const hours of [0.25, 1, 24, 168, 720, 9000]) {
      const times = [...axisLabels(noon - hours * HOUR, noon, 10_000, (hours * HOUR) / 8).keys()]
      const gaps = times.slice(1).map((t, i) => t - (times[i] ?? 0))
      // An hour less on the day the clocks go forward.
      expect(gaps.every((gap) => gap >= (hours * HOUR) / 8 - HOUR)).toBe(true)
      expect(times.length).toBeGreaterThan(0)
    }
  })
})
