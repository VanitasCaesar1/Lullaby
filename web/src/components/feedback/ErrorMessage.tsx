import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

/*
 * The one way to show an error (site/content/docs/design/components.mdx, "ErrorMessage").
 *
 * - `block` (the default): a 2px leading rule in the danger colour, with the text on the ground, for an error about a
 *   whole form, step or action.
 * - `inline`: one line of danger text under a field. Give it an `id` and point the field's `aria-describedby` at it
 *   (SoftField does both).
 *
 * `role="alert"` is for an error that appears after an action (a submit, a click): it is announced when it appears.
 * An error that is there when the page loads, or under a field the person is typing in, is not an alert. `live`
 * keeps an empty alert region mounted so an error that arrives later is announced even where a screen reader
 * ignores newly inserted alerts.
 *
 * Copy: "Couldn't [do the thing]." then what to do (site/content/docs/design/content.mdx).
 */
export function ErrorMessage({
  error,
  inline = false,
  alert = !inline,
  live = false,
  id,
  className,
}: {
  error: ReactNode
  inline?: boolean
  alert?: boolean
  live?: boolean
  id?: string
  className?: string
}) {
  const shown = error !== null && error !== undefined && error !== false && error !== ''
  if (!shown && !live) return null
  const body = shown ? (
    inline ? (
      <p id={id} data-lx-part="error" className="m-0 text-label leading-5 text-[var(--lx-danger-fg)]">{error}</p>
    ) : (
      <div
        id={id}
        data-lx-part="error"
        className="border-s-2 border-[var(--lx-danger-fg)] py-1 ps-4 text-body-sm font-medium leading-5 text-[var(--lx-danger-fg)]"
      >
        {error}
      </div>
    )
  ) : null
  if (live) return <div role="alert" className={cn(!shown && 'empty:absolute', className)}>{body}</div>
  if (!alert) return <div className={className}>{body}</div>
  return <div role="alert" className={className}>{body}</div>
}

/**
 * A success line for the same place: a polite live region that is always mounted, so it is announced when it fills.
 * The filled line carries `data-lx-state="success"`.
 */
export function SuccessMessage({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <div aria-live="polite" className={cn('empty:absolute', className)}>
      {children ? (
        <div data-lx-state="success" className="border-s-2 border-[var(--lx-success-fg)] py-1 ps-4 text-body-sm font-medium leading-5 text-[var(--lx-success-fg)]">
          {children}
        </div>
      ) : null}
    </div>
  )
}
