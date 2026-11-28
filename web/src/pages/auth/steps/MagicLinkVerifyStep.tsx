/**
 * `magic-link/verify`: the page an emailed sign-in link opens. A spinner while the token is checked; then either the
 * flow moves on (the second factor, terms, the app), or this says why it could not: the link is spent or expired, or
 * it was opened somewhere other than the browser that asked for it.
 */
import { CheckCircle, XCircle } from 'lucide-react'
import { Spinner } from '@/components/shadcn/spinner'
import { IconBadge, StepHeader, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { tr } from '@/lib/i18n'

export function MagicLinkVerifyStep({ ctx, status }: StepProps) {
  if (ctx.data.otherDevice) {
    return (
      <div className="text-center" role="status">
        <IconBadge tone="positive"><CheckCircle /></IconBadge>
        <StepHeader title={tr('magic.other_device', "Go back to the device where you started to finish signing in.")} />
      </div>
    )
  }
  return (
    <div className="text-center">
      {!status.error && (
        <div className="py-8" role="status" aria-live="polite">
          <div className="mb-4 flex justify-center"><Spinner aria-hidden className="size-8" /></div>
          <p className="m-0 text-body text-[var(--lx-fg-muted)]">{tr('magic.signing_in', "Signing you in…")}</p>
        </div>
      )}

      {status.error && (
        <div role="alert">
          <IconBadge tone="error"><XCircle /></IconBadge>
          <StepHeader title={tr('magic.failed', "Couldn't sign you in")} className="mb-6">{status.error}</StepHeader>
          <TextLink href="/universal-login">{tr('common.back_to_sign_in', "Back to sign in")}</TextLink>
        </div>
      )}
    </div>
  )
}
