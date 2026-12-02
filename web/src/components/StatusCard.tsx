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
export function StatusCard({ page, ...body }: { page?: PageId } & StatusBodyProps) {
  return (
    <SignInFrame page={page}>
      <StatusBody {...body} />
    </SignInFrame>
  )
}

interface StatusBodyProps {
  status: 'loading' | 'success' | 'error'
  title: string
  message?: string
  action?: ReactNode
}

/** The card's contents without the frame, for a flow step (the flow's page already draws the frame). */
export function StatusBody({ status, title, message, action }: StatusBodyProps) {
  return (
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
          <CardHeader title={title} subtitle={message} state={status} className="mb-6" />
          {action}
        </div>
      )}
    </div>
  )
}

export function StatusLink({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href} className="text-body font-semibold text-[var(--lx-accent-fg)] hover:underline">{children}</a>
}
