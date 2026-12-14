import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

interface Props {
  title?: string
  action?: ReactNode
  className?: string
  children: ReactNode
}

/**
 * The one container in the app: a border and a slightly lighter surface. What is
 * inside adapts to the width of the panel (`@2xl:` and so on), not of the window.
 */
export function Panel({ title, action, className, children }: Props) {
  return (
    <section className="@container min-w-0 overflow-hidden rounded-xl border bg-card">
      {title && (
        <div className="flex h-11 items-center justify-between gap-4 border-b px-4">
          <h2 className="font-medium">{title}</h2>
          {action}
        </div>
      )}
      <div className={cn(className)}>{children}</div>
    </section>
  )
}
