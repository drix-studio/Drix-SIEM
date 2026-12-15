import { endpoint, shortIp } from '@/lib/format'

/** An address and port in a table cell. Hovering shows long addresses in full. */
export function Endpoint({ ip, port }: { ip: string | null; port: number | null }) {
  // An open port has no other side yet.
  if (!ip) return port === null ? null : `port ${port}`
  return <span title={endpoint(ip, port)}>{endpoint(shortIp(ip), port)}</span>
}
