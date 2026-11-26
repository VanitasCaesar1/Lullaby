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
            <p className="m-0 text-[15px] text-[var(--soft-ink-2)]">{title}</p>
          </div>
        ) : (
          <div role={status === 'error' ? 'alert' : 'status'} aria-live="polite">
            <div className={`mx-auto mb-4 flex size-16 items-center justify-center rounded-full ${status === 'success' ? 'bg-[var(--c-positive-surface)]' : 'bg-[var(--c-error-surface)]'}`}>
              {status === 'success'
                ? <CheckCircle size={28} className="text-[var(--c-positive)]" aria-hidden />
                : <XCircle size={28} className="text-[var(--c-error)]" aria-hidden />}
            </div>
            <h1 className="m-0 mb-2 text-[26px] font-semibold leading-8 tracking-tight">{title}</h1>
            {message && <p className="m-0 mb-6 text-[15px] leading-6 text-[var(--soft-ink-2)]">{message}</p>}
            {action}
          </div>
        )}
      </div>
    </SignInFrame>
  )
}

export function StatusLink({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href} className="text-[15px] font-semibold text-[var(--primary-text)] hover:underline">{children}</a>
}
