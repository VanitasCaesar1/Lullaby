import type { ReactNode } from 'react'
import { Spinner } from '@/components/shadcn/spinner'
import { CheckCircle, XCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'

/**
 * The one-card screen the link pages share (email verification, email change, SSO return):
 * a spinner while the link is checked, then the outcome with one way forward.
 */
export function StatusCard({
  status, title, message, action,
}: {
  status: 'loading' | 'success' | 'error'
  title: string
  message?: string
  action?: ReactNode
}) {
  return (
    <SignInFrame>
      <div className="text-center">
        {status === 'loading' ? (
          <div className="py-8" role="status" aria-live="polite">
            <div className="flex justify-center mb-4"><Spinner className="size-8" /></div>
            <p className="m-0 text-body text-[var(--lx-fg-muted)]">{title}</p>
          </div>
        ) : (
          <div role={status === 'error' ? 'alert' : 'status'} aria-live="polite">
            <div className={`mx-auto mb-4 flex size-16 items-center justify-center rounded-full ${status === 'success' ? 'bg-[var(--lx-success-soft)]' : 'bg-[var(--lx-danger-soft)]'}`}>
              {status === 'success'
                ? <CheckCircle size={28} className="text-[var(--lx-success-fg)]" aria-hidden />
                : <XCircle size={28} className="text-[var(--lx-danger-fg)]" aria-hidden />}
            </div>
            <h1 className="m-0 mb-2 text-heading font-semibold leading-8 tracking-tight">{title}</h1>
            {message && <p className="m-0 mb-6 text-body leading-6 text-[var(--lx-fg-muted)]">{message}</p>}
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
