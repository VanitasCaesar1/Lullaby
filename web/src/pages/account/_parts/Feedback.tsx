import type { ReactNode } from 'react'
import { Notice, SoftSkeleton } from '@/components/soft/soft-kit'
import { Spinner } from '@/components/shadcn/spinner'
import { cn } from '@/lib/utils'

/*
 * Small shared parts for the account pages. They belong in the shared kit once the page groups have landed.
 */

/**
 * The page's success and error messages. Success sits in a polite live region that is always mounted (so a screen
 * reader announces the text when it appears); an error is a `role="alert"` Notice. Errors are shown, never swallowed.
 */
export function Feedback({ success, error, className }: { success?: ReactNode; error?: ReactNode; className?: string }) {
  return (
    <>
      <div aria-live="polite" className={cn("empty:absolute", success && className)}>
        {success ? <Notice tone="positive">{success}</Notice> : null}
      </div>
      {error ? <Notice tone="error" className={className}>{error}</Notice> : null}
    </>
  )
}

/** The body of a page while it loads: grey bars where the rows will be. */
export function ListLoading({ rows = 3 }: { rows?: number }) {
  return (
    <div role="status" aria-label="Loading" className="flex flex-col gap-2">
      {Array.from({ length: rows }, (_, i) => <SoftSkeleton key={i} className="h-16" />)}
    </div>
  )
}

/** A button label while its request runs: the spinner in front of the same text. */
export function Busy({ on }: { on: boolean }) {
  return on ? <Spinner aria-hidden role="presentation" /> : null
}
