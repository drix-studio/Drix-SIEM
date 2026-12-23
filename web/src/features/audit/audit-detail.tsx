import type { AuditEntry } from '@/lib/api'
import { navigate } from '@/lib/router'
import { describeDetail, searchUrl } from './describe'

/** What the action was about. Searches are links that repeat them. */
export function AuditDetail({ entry }: { entry: AuditEntry }) {
  const text = describeDetail(entry)
  const url = searchUrl(entry)
  if (!url) return text
  return (
    <a
      href={url}
      title="Repeat this search"
      className="value-link rounded-sm"
      onClick={(e) => {
        // Keep the row click (which opens the side panel) from firing as well.
        e.stopPropagation()
        if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
        e.preventDefault()
        navigate(url)
      }}
    >
      {text}
    </a>
  )
}
