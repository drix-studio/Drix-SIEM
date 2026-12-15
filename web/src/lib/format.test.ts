import { describe, expect, it } from 'vitest'
import { change, endpoint, shortIp, words } from './format'

describe('format', () => {
  it('shortens long IPv6 addresses only', () => {
    expect(shortIp('2606:4700:4400:83a:d3a7:190e:ae04:9365')).toBe('2606:…:9365')
    expect(endpoint(shortIp('2a02:aa7:4600:1b2c:8de:5d03:f64d:bfa3'), 53063)).toBe('[2a02:…:bfa3]:53063')
    for (const ip of ['192.168.100.200', '::1', 'fe80::1', '2001:db8::7']) expect(shortIp(ip)).toBe(ip)
  })

  it('compares with the period before', () => {
    expect([change(118, 100), change(50, 100), change(5, 5), change(5, 0), change(5, undefined)]).toEqual([
      '+18%',
      '−50%',
      '0%',
      null,
      null,
    ])
  })

  it('turns slugs into words', () => {
    expect(words('wifi_client_connected')).toBe('WiFi client connected')
  })
})
