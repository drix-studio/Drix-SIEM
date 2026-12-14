import { describe, expect, it } from 'vitest'
import { DEFAULT_FILTERS, fromUrl, parseSearch, toQuery, toUrl } from './filters'

const now = new Date('2026-12-14T12:00:00Z')

describe('filters', () => {
  it('survives a round trip through the URL', () => {
    const filters = { ...DEFAULT_FILTERS, range: '7d' as const, q: 'a&b=c #1', ip: '::1', port: '22' }
    expect(fromUrl(toUrl(filters))).toEqual(filters)
  })

  it('ignores an unknown range in the URL', () => {
    expect(fromUrl('?range=toString').range).toBe('24h')
  })

  it('resolves relative ranges and leaves out empty filters', () => {
    const query = toQuery({ ...DEFAULT_FILTERS, range: '1h', user: '  ' }, now)
    expect(String(query)).toBe('from=2026-12-14T11%3A00%3A00.000Z&to=2026-12-14T12%3A00%3A00.000Z')
  })

  it('explains invalid input', () => {
    const custom = { ...DEFAULT_FILTERS, range: 'custom' as const }
    expect(toQuery(custom, now)).toMatch(/both/)
    expect(toQuery({ ...custom, from: '2026-01-02T00:00Z', to: '2026-01-01T00:00Z' }, now)).toMatch(/before/)
    expect(toQuery({ ...DEFAULT_FILTERS, port: '99999' }, now)).toMatch(/port/)
    expect(toQuery({ ...DEFAULT_FILTERS, ip: 'gateway' }, now)).toMatch(/IP address/)
  })
})

describe('parseSearch', () => {
  it('separates filters from text', () => {
    expect(parseSearch('failed port:22 user:"anna b"  login IP:fe80::1')).toEqual({
      q: 'failed login',
      port: '22',
      user: 'anna b',
      ip: 'fe80::1',
    })
  })

  it('leaves everything else as text', () => {
    expect(parseSearch('error:timeout at 12:30:01')).toEqual({ q: 'error:timeout at 12:30:01' })
    expect(parseSearch('  ')).toEqual({})
  })
})
