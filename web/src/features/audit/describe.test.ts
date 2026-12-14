import { describe, expect, it } from 'vitest'
import type { AuditEntry } from '@/lib/api'
import { describeDetail, searchUrl } from './describe'

const entry = (action: string, detail: AuditEntry['detail']): AuditEntry => ({
  id: 1,
  at: '2026-12-14T12:00:00Z',
  username: 'anna',
  ip: '10.0.0.5',
  action,
  outcome: 'success',
  detail,
})
const period = { from: '2026-12-14T11:00:00Z', to: '2026-12-14T12:00:00Z' }

describe('audit details', () => {
  it('describes and repeats a search', () => {
    const search = entry('events.search', { ...period, q: 'failed', port: 22 })
    expect(describeDetail(search)).toMatch(/^“failed” port:22 · 14 Dec, /)
    const url = new URL(searchUrl(search) ?? '', 'https://x')
    expect(url.pathname).toBe('/events')
    expect(Object.fromEntries(url.searchParams)).toEqual({ range: 'custom', ...period, q: 'failed', port: '22' })
  })

  it('copes with other actions and missing details', () => {
    expect(describeDetail(entry('user.add', { username: 'bob' }))).toBe('bob')
    expect(describeDetail(entry('login', null))).toBe('')
    expect(describeDetail(entry('events.search', {}))).toBe('All events')
    expect(searchUrl(entry('login', {}))).toBeNull()
  })
})
