import { zodResolver } from '@hookform/resolvers/zod'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { Logo } from '@/components/logo'
import { Button } from '@/components/ui/button'
import { Field, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { api, errorText, type User } from '@/lib/api'

const schema = z.object({
  username: z.string().trim().min(1, 'Enter your username'),
  password: z.string().min(1, 'Enter your password'),
})

export function LoginPage({ onLogin }: { onLogin: (user: User) => void }) {
  const form = useForm({ resolver: zodResolver(schema), defaultValues: { username: '', password: '' } })
  const { errors, isSubmitting } = form.formState

  const submit = form.handleSubmit(async ({ username, password }) => {
    try {
      onLogin(await api.login(username, password))
    } catch (error) {
      form.resetField('password')
      form.setError('root', { message: errorText(error) })
      form.setFocus('password')
    }
  })
  return (
    <main className="grid min-h-svh place-items-center p-4">
      <div className="w-full max-w-80 pb-[10vh]">
        <Logo className="size-7" />
        <h1 className="mt-5 text-2xl font-semibold tracking-tight">Log in to Drix SIEM</h1>
        <form onSubmit={submit} noValidate className="mt-6">
          <FieldGroup className="gap-4">
            <Field data-invalid={!!errors.username}>
              <FieldLabel htmlFor="username">Username</FieldLabel>
              <Input
                id="username"
                className="h-9 bg-card"
                autoComplete="username"
                autoCapitalize="none"
                autoFocus
                aria-invalid={!!errors.username}
                {...form.register('username')}
              />
              <FieldError errors={[errors.username]} />
            </Field>
            <Field data-invalid={!!errors.password}>
              <FieldLabel htmlFor="password">Password</FieldLabel>
              <Input
                id="password"
                className="h-9 bg-card"
                type="password"
                autoComplete="current-password"
                aria-invalid={!!errors.password}
                {...form.register('password')}
              />
              <FieldError errors={[errors.password]} />
            </Field>
            <FieldError errors={[errors.root]} />
            <Button type="submit" size="lg" disabled={isSubmitting}>
              {isSubmitting ? 'Logging in…' : 'Log in'}
            </Button>
          </FieldGroup>
        </form>
      </div>
    </main>
  )
}
