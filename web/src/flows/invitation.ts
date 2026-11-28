/**
 * `invitation`: the page an organization invitation email opens (`/invite/:token`). The token is in the address, so the
 * waiting step survives a refresh. Signed out, the page parks the token and sends the person to sign in, which returns
 * here (`pendingInvitePath()`); signed in, it accepts the invitation and offers to switch to the organization.
 */
import { InvitationStep } from '@/pages/auth/steps/InvitationStep'
import { ApiError } from '@/lib/api'
import { accountOrgs, forgetPendingInvite, rememberPendingInvite } from '@/lib/api-helpers'
import { describeError, errorCode } from '@/lib/errors'
import { tr } from '@/lib/i18n'
import type { FlowData, FlowDefinition, StepCall } from './types'

type InvitationError = NonNullable<FlowData['invitation']['error']>

function invitationError(err: unknown, email?: string): InvitationError {
  const status = err instanceof ApiError ? err.status : 0
  const message = err instanceof Error ? describeError(err) : ''
  if (status === 404) {
    return {
      title: tr('invite.not_valid', "This invitation doesn't work"),
      message: tr('invite.not_valid_body', "It has expired, was withdrawn or was already used. Ask the organization to send a new one."),
    }
  }
  if (errorCode(err) === 'invitation_for_another_account') {
    return {
      title: tr('invite.wrong_account', "Wrong account"),
      message: email
        ? tr('invite.wrong_account_as', "This invitation was sent to a different email or phone number, and you're signed in as {email}. Sign in with the invited one to accept it.", { email })
        : tr('invite.wrong_account_body', "This invitation was sent to a different email or phone number. Sign in with the invited one to accept it."),
      otherAccount: true,
    }
  }
  if (status === 403) return { title: tr('invite.join_failed', "Couldn't join the organization"), message: message || tr('invite.cannot_join', "You can't join this organization.") }
  return { title: tr('invite.accept_failed', "Couldn't accept the invitation"), message: message || tr('invite.try_link_again', "Open the link from your email again.") }
}

const accept: StepCall = async (ctx, _input, env) => {
  const token = ctx.data.invitation?.token ?? ''
  try {
    const res = await accountOrgs.acceptInvitation(token)
    forgetPendingInvite()
    const orgs = await accountOrgs.list().catch(() => [])
    const name = orgs.find((o) => o.id === res.organization_id)?.name ?? tr('common.the_organization', "the organization")
    return { outcome: 'view:joined', data: { invitation: { token, joined: { orgId: res.organization_id, name, roles: res.roles.map((r) => r.name) } } } }
  } catch (err) {
    // Signed out: park the token across the sign-in, which returns to this page.
    if (err instanceof ApiError && err.status === 401) {
      rememberPendingInvite(token)
      env.leave('/universal-login')
      return { outcome: 'method:sign-in' }
    }
    // A spent or wrong-account token has no use after signing in again as the same user.
    forgetPendingInvite()
    return { outcome: 'view:error', data: { invitation: { token, error: invitationError(err) } } }
  }
}

/** Switch to the organization just joined, then open the account's organizations. */
const switchOrg: StepCall = async (ctx, input, env) => {
  await accountOrgs.switchOrg((input as { orgId: string }).orgId)
  env.navigate('/account/organizations')
  return { outcome: 'ok' }
}

export const invitationFlow: FlowDefinition = {
  id: 'invitation',
  page: 'invitation',
  start: 'invitation/accept',
  defaults: {},
  steps: [
    {
      id: 'invitation/accept',
      component: InvitationStep,
      enter: accept,
      call: switchOrg,
      routes: ['POST /organizations/invitations/:token/accept', 'POST /switch-org'],
      on: { 'method:sign-in': { end: 'redirected' }, ok: { end: 'redirected' } },
      // A waiting step: the token is in the address and nothing secret is held.
      resumable: true,
      lostState: { goTo: 'invitation/accept' },
      exceptions: import.meta.env.PROD ? undefined : { 'Signed out': 'Parks the token and sends the person to sign in; `pendingInvitePath()` brings them back here.' },
    },
  ],
}
