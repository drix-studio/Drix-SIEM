import type { AuditEntry } from '@/lib/api'
import { describeDetail } from './describe'

/** What the action was about, as plain text. The side panel carries the repeat-search link. */
export function AuditDetail({ entry }: { entry: AuditEntry }) {
  return describeDetail(entry)
}
