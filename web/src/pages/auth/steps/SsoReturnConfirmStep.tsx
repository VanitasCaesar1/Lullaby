/** `sso-return/confirm`: a sign-in the organization's portal started waits for the person to say so. */
import { Building2 } from 'lucide-react'
import { Notice } from '@/components/soft/soft-kit'
import { IconBadge, SecurityNotice, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { tr, trNodes } from '@/lib/i18n'
import { useProductName } from '@/lib/product'
import { signInPath } from '@/lib/returnTo'

export function SsoReturnConfirmStep({ ctx, report, status }: StepProps) {
  const productName = useProductName()
  const portal = ctx.data.portal
  if (!portal) return null
  return (
    <>
      <IconBadge><Building2 aria-hidden /></IconBadge>
      <StepHeader title={tr('sso.continue_to', "Continue to {product}?", { product: productName })}>
        {trNodes('sso.continue_as', "Continue as {email} from {org}.", {
          email: <strong className="font-semibold text-[var(--lx-fg)]">{portal.email}</strong>,
          org: portal.org,
        })}
      </StepHeader>
      <div className="flex flex-col gap-5">
        {portal.replacesOther && (
          <SecurityNotice>
            <Notice tone="warning">
              {tr('sso.replaces_account', "This browser is signed in to a different account. Continuing signs that account out.")}
            </Notice>
          </SecurityNotice>
        )}
        <SubmitButton type="button" pending={status.pending} busy={tr('ul.continuing', "Continuing…")} onClick={() => report({ type: 'submit' })}>{tr('ul.continue', "Continue")}</SubmitButton>
        <p className="m-0 text-center">
          <TextLink href={signInPath()}>{tr('sso.not_you', "Not you? Sign in another way")}</TextLink>
        </p>
      </div>
    </>
  )
}
