import type { ReactNode } from 'react'
import { CardHeader } from '@/components/soft/soft-kit'
import { Spinner } from '@/components/shadcn/spinner'
import { CheckCircle, XCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import type { PageId } from '@/lib/pages'

/**
 * The one-card screen the link pages share (email verification, email change, SSO return):
 * a spinner while the link is checked, then the outcome with one way forward.
 */
export function StatusCard({
  status, title, message, action, page,
}: {
  /** The page's public id (`data-lx-page`). */
  page?: PageId
  status: 'loading' | 'success' | 'error'
  title: string
  message?: string
  action?: ReactNode
}) {
  return (
    <SignInFrame page={page}>
      <div className="text-center">
        {status === 'loading' ? (
          <div className="py-8" role="status" aria-live="polite">
            <div className="flex justify-center mb-4"><Spinner aria-hidden className="size-8" /></div>
            <p className="m-0 text-body text-[var(--lx-fg-muted)]">{title}</p>
          </div>
        ) : (
          <div role={status === 'error' ? 'alert' : 'status'} aria-live="polite">
            <div className={`mx-auto mb-4 flex size-16 items-center justify-center rounded-full ${status === 'success' ? 'bg-[var(--lx-success-soft)]' : 'bg-[var(--lx-danger-soft)]'}`}>
              {status === 'success'
                ? <CheckCircle size={28} className="text-[var(--lx-success-fg)]" aria-hidden />
                : <XCircle size={28} className="text-[var(--lx-danger-fg)]" aria-hidden />}
            </div>
            <CardHeader title={title} subtitle={message} className="mb-6" />
            {action}
          </div>
        )}
      </div>
    </SignInFrame>
  )
}

export function StatusLink({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href} className="text-body font-semibold text-[var(--lx-accent-fg)] hover:underline">{children}</a>
}
