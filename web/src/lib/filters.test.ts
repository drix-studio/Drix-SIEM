import { describe, expect, it } from 'vitest'
import { DEFAULT_FILTERS, fromUrl, toLocalInput, toQuery, toUrl } from './filters'

const now = new Date('2026-12-14T12:00:00Z')

describe('filters', () => {
  it('survives a round trip through the URL', () => {
    const filters = { ...DEFAULT_FILTERS, range: '24h' as const, q: 'a&b=c #1', ip: '::1' }
    expect(fromUrl(toUrl(filters))).toEqual(filters)
  })

  it('ignores an unknown range in the URL', () => {
    expect(fromUrl('?range=toString').range).toBe('1h')
  })

  it('resolves relative ranges and leaves out empty filters', () => {
    const query = toQuery({ ...DEFAULT_FILTERS, user: '  ' }, now)
    expect(String(query)).toBe('from=2026-12-14T11%3A00%3A00.000Z&to=2026-12-14T12%3A00%3A00.000Z')
  })

  it('reads custom times as local time', () => {
    const custom = { ...DEFAULT_FILTERS, range: 'custom' as const, from: toLocalInput(now), to: '2030-01-01T00:00' }
    expect((toQuery(custom, now) as URLSearchParams).get('from')).toBe(now.toISOString())
  })

  it('explains invalid custom ranges', () => {
    const custom = { ...DEFAULT_FILTERS, range: 'custom' as const }
    expect(toQuery(custom, now)).toMatch(/both/)
    expect(toQuery({ ...custom, from: '2026-01-02T00:00', to: '2026-01-01T00:00' }, now)).toMatch(/before/)
  })
})
