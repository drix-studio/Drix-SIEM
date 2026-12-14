import { zodResolver } from '@hookform/resolvers/zod'
import { useContext } from 'react'
import { useForm } from 'react-hook-form'
import { toast } from 'sonner'
import { z } from 'zod'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { ApiError, api, errorText } from '@/lib/api'
import { SessionEnded } from '@/lib/use-request'

// The server checks the same rules; this only answers sooner.
const schema = z
  .object({
    current: z.string().min(1, 'Enter your current password'),
    next: z.string().min(12, 'Use at least 12 characters').max(256, 'Use at most 256 characters'),
    repeat: z.string(),
  })
  .refine((form) => form.next === form.repeat, { path: ['repeat'], message: 'The passwords are not the same' })

const FIELDS = [
  { name: 'current', label: 'Current password', autoComplete: 'current-password', hint: '' },
  { name: 'next', label: 'New password', autoComplete: 'new-password', hint: 'At least 12 characters.' },
  { name: 'repeat', label: 'Repeat new password', autoComplete: 'new-password', hint: '' },
] as const

export function PasswordForm() {
  const onSessionEnded = useContext(SessionEnded)
  const form = useForm({ resolver: zodResolver(schema), defaultValues: { current: '', next: '', repeat: '' } })
  const { errors, isSubmitting } = form.formState

  const submit = form.handleSubmit(async ({ current, next }) => {
    try {
      await api.changePassword(current, next)
      form.reset()
      toast.success('Password changed', { description: 'Your other sessions were ended.' })
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) onSessionEnded()
      // After the length check above, what is left is usually the current password.
      else if (error instanceof ApiError && error.status === 400) form.setError('current', { message: error.message })
      else toast.error('Password not changed', { description: errorText(error) })
    }
  })
  return (
    <form onSubmit={submit} noValidate>
      <FieldGroup className="max-w-sm gap-4">
        {FIELDS.map(({ name, label, autoComplete, hint }) => (
          <Field key={name} data-invalid={!!errors[name]}>
            <FieldLabel htmlFor={name}>{label}</FieldLabel>
            <Input id={name} type="password" autoComplete={autoComplete} aria-invalid={!!errors[name]} {...form.register(name)} />
            {hint && !errors[name] && <FieldDescription>{hint}</FieldDescription>}
            <FieldError errors={[errors[name]]} />
          </Field>
        ))}
        <div>
          <Button type="submit" disabled={isSubmitting}>
            {isSubmitting ? 'Changing…' : 'Change password'}
          </Button>
        </div>
      </FieldGroup>
    </form>
  )
}
