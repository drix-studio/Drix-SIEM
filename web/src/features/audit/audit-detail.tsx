import type { AuditEntry } from '@/lib/api'
import { link } from '@/lib/router'
import { describeDetail, searchUrl } from './describe'

/** What the action was about. Searches are links that repeat them. */
export function AuditDetail({ entry }: { entry: AuditEntry }) {
  const text = describeDetail(entry)
  const url = searchUrl(entry)
  if (!url) return text
  return (
    <a {...link(url)} title="Repeat this search" className="value-link rounded-sm">
      {text}
    </a>
  )
}
