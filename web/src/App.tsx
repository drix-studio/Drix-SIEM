import { useCallback, useEffect, useState } from 'react'
import { AppShell } from '@/components/app-shell'
import { ErrorState } from '@/components/states'
import { LoginPage } from '@/features/auth/login-page'
import { ApiError, api, errorText, type User } from '@/lib/api'
import { CurrentUserProvider } from '@/lib/auth'
import { SessionEnded } from '@/lib/use-request'

type Session = { state: 'loading' } | { state: 'error'; message: string } | { state: 'ready'; user: User | null }

export function App() {
  const [session, setSession] = useState<Session>({ state: 'loading' })

  const check = useCallback(() => {
    api.me().then(
      (user) => setSession({ state: 'ready', user }),
      (error: unknown) => {
        if (error instanceof ApiError && error.status === 401) setSession({ state: 'ready', user: null })
        else setSession({ state: 'error', message: errorText(error) })
      },
    )
  }, [])
  useEffect(check, [check])

  const onLogin = useCallback((user: User) => setSession({ state: 'ready', user }), [])
  const onLogout = useCallback(() => setSession({ state: 'ready', user: null }), [])

  if (session.state === 'loading') return null
  if (session.state === 'error') {
    return (
      <main className="mx-auto grid min-h-svh max-w-md place-items-center p-4">
        <ErrorState message={session.message} onRetry={check} />
      </main>
    )
  }
  if (!session.user) return <LoginPage onLogin={onLogin} />
  return (
    <SessionEnded value={onLogout}>
      <CurrentUserProvider value={session.user}>
        <AppShell user={session.user} onLogout={onLogout} />
      </CurrentUserProvider>
    </SessionEnded>
  )
}
