/**
 * `sso-return/finish`: where an organization's sign-in comes back to. A spinner while the handoff is spent; if it
 * cannot finish, the page's words for why and a way to sign in again (the request this tab parked, else the plain
 * sign-in page).
 */
import { XCircle } from 'lucide-react'
import { Spinner } from '@/components/shadcn/spinner'
import { IconBadge, StepHeader, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { isOAuthFlow } from '@/lib/oauth'
import { tr } from '@/lib/i18n'
import { ssoRestartPath } from '@/lib/returnTo'
import { ssoNotFinished } from '@/lib/ssoErrors'

export function SsoReturnStep({ ctx, status }: StepProps) {
  if (!status.error) {
    return (
      <div className="text-center">
        <div className="py-8" role="status" aria-live="polite">
          <div className="mb-4 flex justify-center"><Spinner aria-hidden className="size-8" /></div>
          <p className="m-0 text-body text-[var(--lx-fg-muted)]">{tr('sso.finishing', "Finishing single sign-on…")}</p>
        </div>
      </div>
    )
  }
  return (
    <div className="text-center" role="alert">
      <IconBadge tone="error"><XCircle /></IconBadge>
      <StepHeader title={ssoNotFinished()} className="mb-6">{status.error}</StepHeader>
      <TextLink href={ssoRestartPath({ oauth: isOAuthFlow(ctx.oauth) ? ctx.oauth : null })}>{tr('ul.sign_in', "Sign in")}</TextLink>
    </div>
  )
}
