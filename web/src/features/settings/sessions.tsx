import { useState } from 'react'
import { toast } from 'sonner'
import { Panel } from '@/components/panel'
import { ErrorState, RowsSkeleton } from '@/components/states'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { api, errorText } from '@/lib/api'
import { ago, full } from '@/lib/format'
import { useRequest } from '@/lib/use-request'

export function Sessions() {
  const [query, setQuery] = useState(() => new URLSearchParams())
  const { data, error } = useRequest(api.sessions, query)
  const [busy, setBusy] = useState(false)
  const reload = () => setQuery(new URLSearchParams())

  async function endOthers() {
    setBusy(true)
    try {
      const { ended } = await api.endOtherSessions()
      toast.success(`${ended} ${ended === 1 ? 'session' : 'sessions'} ended`)
    } catch (cause) {
      toast.error('Could not end the sessions', { description: errorText(cause) })
    }
    setBusy(false)
    reload()
  }
  if (error) return <ErrorState message={error} onRetry={reload} />
  const others = data?.filter((session) => !session.current).length ?? 0
  return (
    <Panel>
      {!data && <RowsSkeleton rows={2} />}
      <ul className="divide-y text-xs">
        {data?.map((session) => (
          <li key={`${session.created_at}${session.current}`} className="flex h-10 items-center gap-3 px-4">
            <span title={full(session.created_at)}>Logged in {ago(Date.parse(session.created_at))}</span>
            {session.current && <Badge variant="outline">This session</Badge>}
            <span className="ml-auto text-muted-foreground" title={full(session.last_seen)}>
              Used {ago(Date.parse(session.last_seen))}
            </span>
          </li>
        ))}
      </ul>
      {data && (
        <div className="flex items-center justify-between gap-4 border-t px-4 py-3">
          <p className="text-xs text-muted-foreground">{others === 0 ? 'You are not logged in anywhere else.' : 'Do you not recognise one? End it and change your password.'}</p>
          <Button variant="outline" disabled={busy || others === 0} onClick={endOthers}>
            End other sessions
          </Button>
        </div>
      )}
    </Panel>
  )
}
