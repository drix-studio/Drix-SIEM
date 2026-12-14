import { zodResolver } from '@hookform/resolvers/zod'
import { CalendarIcon, CheckIcon, ChevronDownIcon, RotateCwIcon } from 'lucide-react'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { Button } from '@/components/ui/button'
import { Field, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { type Filters, RANGES, type RelativeRange, toLocalInput } from '@/lib/filters'
import { clock, shortDay, zone } from '@/lib/format'

type Time = Pick<Filters, 'range' | 'from' | 'to'>

interface Props {
  value: Time
  loading: boolean
  onChange: (time: Time) => void
  onRefresh: () => void
}

export function RangePicker({ value, loading, onChange, onRefresh }: Props) {
  const [open, setOpen] = useState(false)
  const choose = (time: Time) => {
    setOpen(false)
    onChange(time)
  }
  return (
    <div className="flex items-center gap-2">
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button variant="outline">
            <CalendarIcon aria-hidden className="text-muted-foreground" />
            {label(value)}
            <ChevronDownIcon aria-hidden className="text-muted-foreground" />
          </Button>
        </PopoverTrigger>
        <PopoverContent align="end" className="w-72 gap-0 p-0">
          <ul className="p-1">
            {Object.entries(RANGES).map(([range, { label }]) => (
              <li key={range}>
                <button
                  type="button"
                  aria-pressed={value.range === range}
                  className="flex h-8 w-full items-center justify-between rounded-md px-2 hover:bg-muted"
                  onClick={() => choose({ range: range as RelativeRange, from: '', to: '' })}
                >
                  {label}
                  {value.range === range && <CheckIcon aria-hidden className="size-4" />}
                </button>
              </li>
            ))}
          </ul>
          <CustomRange value={value} onApply={choose} />
        </PopoverContent>
      </Popover>
      <Button variant="outline" size="icon" aria-label="Refresh" disabled={loading} onClick={onRefresh}>
        <RotateCwIcon aria-hidden className={loading ? 'animate-spin' : ''} />
      </Button>
    </div>
  )
}

const schema = z
  .object({ from: z.string().min(1, 'Choose a start'), to: z.string().min(1, 'Choose an end') })
  .refine(({ from, to }) => from < to, { path: ['to'], message: 'The end must be after the start' })

function CustomRange({ value, onApply }: { value: Time; onApply: (time: Time) => void }) {
  const form = useForm({
    resolver: zodResolver(schema),
    defaultValues: () => {
      const minutes = value.range === 'custom' ? 60 : RANGES[value.range].minutes
      const from = value.from ? new Date(value.from) : new Date(Date.now() - minutes * 60_000)
      const to = value.to ? new Date(value.to) : new Date()
      return Promise.resolve({ from: toLocalInput(from), to: toLocalInput(to) })
    },
  })
  const { errors } = form.formState
  const submit = form.handleSubmit(({ from, to }) =>
    onApply({ range: 'custom', from: new Date(from).toISOString(), to: new Date(to).toISOString() }),
  )
  return (
    <form onSubmit={submit} noValidate className="grid gap-3 border-t p-3">
      {(['from', 'to'] as const).map((name) => (
        <Field key={name} data-invalid={!!errors[name]}>
          <FieldLabel htmlFor={`range-${name}`}>{name === 'from' ? 'From' : 'To'}</FieldLabel>
          <Input id={`range-${name}`} type="datetime-local" aria-invalid={!!errors[name]} {...form.register(name)} />
          <FieldError errors={[errors[name]]} />
        </Field>
      ))}
      <div className="flex items-center justify-between gap-3">
        <span className="text-xs text-muted-foreground">{zone}</span>
        <Button type="submit">Apply</Button>
      </div>
    </form>
  )
}

function label({ range, from, to }: Time): string {
  if (range !== 'custom') return RANGES[range].label
  const [start, end] = [new Date(from), new Date(to)]
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return 'Choose a period'
  const sameDay = start.toDateString() === end.toDateString()
  const year = start.getFullYear() === new Date().getFullYear() ? '' : ` ${start.getFullYear()}`
  return `${shortDay(start)}${year}, ${clock(start)} – ${sameDay ? '' : `${shortDay(end)}, `}${clock(end)}`
}
