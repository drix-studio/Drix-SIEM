import { useCallback, useEffect, useState } from 'react'
import { LoginPage } from '@/components/login-page'
import { SearchPage } from '@/components/search-page'
import { Button } from '@/components/ui/button'
import { ApiError, api, type User } from '@/lib/api'

type Session = { state: 'loading' } | { state: 'error'; message: string } | { state: 'ready'; user: User | null }

export function App() {
  const [session, setSession] = useState<Session>({ state: 'loading' })

  const check = useCallback(() => {
    api.me().then(
      (user) => setSession({ state: 'ready', user }),
      (error: unknown) => {
        if (error instanceof ApiError && error.status === 401) setSession({ state: 'ready', user: null })
        else setSession({ state: 'error', message: error instanceof Error ? error.message : String(error) })
      },
    )
  }, [])
  useEffect(check, [check])

  const onLogin = useCallback((user: User) => setSession({ state: 'ready', user }), [])
  const onLogout = useCallback(() => setSession({ state: 'ready', user: null }), [])

  if (session.state === 'loading') return null
  if (session.state === 'error') {
    return (
      <main className="flex min-h-svh flex-col items-center justify-center gap-4 p-4 text-center">
        <p role="alert">{session.message}</p>
        <Button onClick={check}>Try again</Button>
      </main>
    )
  }
  return session.user ? <SearchPage user={session.user} onLogout={onLogout} /> : <LoginPage onLogin={onLogin} />
}
