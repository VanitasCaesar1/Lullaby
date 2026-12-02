/**
 * `invitation/accept`: the page an organization invitation opens. A spinner while the invitation is accepted, then the
 * organization joined (with a way to switch to it) or why it could not be.
 */
import { useState } from 'react'
import { CheckCircle, XCircle } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Spinner } from '@/components/shadcn/spinner'
import { TintTag } from '@/components/soft/soft-kit'
import { IconBadge, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { rememberPendingInvite } from '@/lib/api-helpers'
import { useAuth } from '@/lib/auth'
import { tr } from '@/lib/i18n'

export function InvitationStep({ ctx, report, status }: StepProps) {
  const [, actions] = useAuth()
  const [switching, setSwitching] = useState(false)
  const invitation = ctx.data.invitation
  const joined = invitation?.joined
  const failure = invitation?.error

  const signInAgain = async () => {
    rememberPendingInvite(invitation?.token ?? '')
    await actions.logout()
  }

  return (
    <div className="text-center">
      {!joined && !failure && (
        <div className="py-8" role="status" aria-live="polite">
          <div className="mb-4 flex justify-center"><Spinner aria-hidden className="size-8" /></div>
          <p className="m-0 text-body text-[var(--lx-fg-muted)]">{tr('invite.accepting', "Accepting your invitation…")}</p>
        </div>
      )}

      {joined && (
        <>
          <IconBadge tone="positive"><CheckCircle /></IconBadge>
          <StepHeader title={tr('invite.joined', "You joined {org}", { org: joined.name })} className="mb-4" />
          {joined.roles.length > 0 && (
            <div className="mb-4 flex flex-wrap justify-center gap-1.5">
              {joined.roles.map((r) => <TintTag key={r}>{r}</TintTag>)}
            </div>
          )}
          <p className="m-0 mb-6 text-body leading-6 text-[var(--lx-fg-muted)]">{tr('invite.switch_now', "Switch to it now to work in this organization, or do it later from your account.")}</p>
          {status.error && <p role="alert" className="m-0 mb-4 text-body-sm text-[var(--lx-danger-fg)]">{status.error}</p>}
          <div className="flex flex-col items-center gap-4">
            <SubmitButton
              type="button"
              pending={switching || status.pending}
              busy={tr('invite.switching', "Switching…")}
              onClick={() => { setSwitching(true); report({ type: 'submit', value: { orgId: joined.orgId } }) }}
            >
              {tr('invite.switch_to', "Switch to {org}", { org: joined.name })}
            </SubmitButton>
            <TextLink href="/account/organizations">{tr('invite.continue_without', "Continue without switching")}</TextLink>
          </div>
        </>
      )}

      {failure && (
        <div role="alert">
          <IconBadge tone="error"><XCircle /></IconBadge>
          <StepHeader title={failure.title} className="mb-6">{failure.message}</StepHeader>
          {failure.otherAccount
            ? <Button type="button" variant="secondary" className="w-full" onClick={signInAgain}>{tr('invite.other_account', "Sign in with another account")}</Button>
            : <TextLink href="/account/organizations">{tr('invite.my_orgs', "Go to my organizations")}</TextLink>}
        </div>
      )}
    </div>
  )
}
