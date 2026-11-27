import { useEffect, useRef, useState } from 'react'
import { Navigate, useNavigate, useParams } from 'react-router'
import { CheckCircle, XCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { Spinner } from '@/components/shadcn/spinner'
import { TintTag } from '@/components/soft/soft-kit'
import { IconBadge, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import { ApiError } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { accountOrgs, forgetPendingInvite, rememberPendingInvite } from '@/lib/api-helpers'

type Outcome =
  | { kind: 'joined'; orgId: string; name: string; roles: string[] }
  | { kind: 'error'; title: string; message: string; otherAccount?: boolean }

function describeError(err: unknown, email?: string): Outcome {
  const status = err instanceof ApiError ? err.status : 0
  const message = err instanceof Error ? err.message : ''
  if (status === 404) {
    return {
      kind: 'error',
      title: 'Invitation not valid',
      message: 'This invitation has expired, been revoked or already been used. Ask the organization to send a new one.',
    }
  }
  if (status === 403 && /different account/i.test(message)) {
    return {
      kind: 'error',
      title: 'Wrong account',
      message: `This invitation was sent to a different email or phone number${email ? `, and you are signed in as ${email}` : ''}. Sign in with the invited one to accept it.`,
      otherAccount: true,
    }
  }
  if (status === 403) {
    return { kind: 'error', title: 'Could not join', message: message || 'You cannot join this organization.' }
  }
  return { kind: 'error', title: 'Could not accept the invitation', message: message || 'Something went wrong. Try the link again.' }
}

/** Landing page of an organization invitation email (`/invite/:token`). */
export function Invite() {
  const { token = '' } = useParams()
  const [auth, actions] = useAuth()
  const navigate = useNavigate()
  const [outcome, setOutcome] = useState<Outcome | null>(null)
  const [switching, setSwitching] = useState(false)
  const [switchError, setSwitchError] = useState('')
  // The token works once and StrictMode runs effects twice in development.
  const started = useRef('')

  useEffect(() => {
    if (auth.loading) return
    if (!auth.authenticated) return
    if (started.current === token) return
    started.current = token
    setOutcome(null)

    accountOrgs.acceptInvitation(token)
      .then(async (res) => {
        forgetPendingInvite()
        const orgs = await accountOrgs.list().catch(() => [])
        const name = orgs.find((o) => o.id === res.organization_id)?.name ?? 'the organization'
        setOutcome({ kind: 'joined', orgId: res.organization_id, name, roles: res.roles.map((r) => r.name) })
      })
      .catch((err) => {
        // A spent or wrong-account token has no use after signing in again as the same user.
        if (!(err instanceof ApiError && err.status === 401)) forgetPendingInvite()
        setOutcome(describeError(err, auth.user?.email))
      })
  }, [auth.loading, auth.authenticated, auth.user?.email, token])

  if (!auth.loading && !auth.authenticated) {
    // Parked across the sign-in; the sign-in page returns here with pendingInvitePath().
    rememberPendingInvite(token)
    return <Navigate to="/universal-login" replace />
  }

  const switchAndContinue = async (orgId: string) => {
    setSwitching(true); setSwitchError('')
    try {
      await accountOrgs.switchOrg(orgId)
      navigate('/account/organizations')
    } catch (err) {
      setSwitchError(err instanceof Error ? err.message : 'Could not switch organization')
      setSwitching(false)
    }
  }

  const signInAgain = async () => {
    rememberPendingInvite(token)
    await actions.logout()
  }

  return (
    <SignInFrame>
      <div className="text-center">
        {!outcome && (
          <div className="py-8" role="status" aria-live="polite">
            <div className="mb-4 flex justify-center"><Spinner className="size-8" /></div>
            <p className="m-0 text-body text-[var(--lx-fg-muted)]">Accepting your invitation...</p>
          </div>
        )}

        {outcome?.kind === 'joined' && (
          <>
            <IconBadge tone="positive"><CheckCircle /></IconBadge>
            <StepHeader title={`You joined ${outcome.name}`} className="mb-4" />
            {outcome.roles.length > 0 && (
              <div className="mb-4 flex flex-wrap justify-center gap-1.5">
                {outcome.roles.map((r) => <TintTag key={r}>{r}</TintTag>)}
              </div>
            )}
            <p className="m-0 mb-6 text-body leading-6 text-[var(--lx-fg-muted)]">Switch to it now to work in this organization, or do it later from your account.</p>
            {switchError && <p role="alert" className="m-0 mb-4 text-body-sm text-[var(--lx-danger-fg)]">{switchError}</p>}
            <div className="flex flex-col items-center gap-4">
              <SubmitButton type="button" pending={switching} busy={`Switch to ${outcome.name}`} onClick={() => switchAndContinue(outcome.orgId)}>
                Switch to {outcome.name}
              </SubmitButton>
              <TextLink href="/account/organizations">Continue without switching</TextLink>
            </div>
          </>
        )}

        {outcome?.kind === 'error' && (
          <div role="alert">
            <IconBadge tone="error"><XCircle /></IconBadge>
            <StepHeader title={outcome.title} className="mb-6">{outcome.message}</StepHeader>
            {outcome.otherAccount
              ? <Button type="button" variant="secondary" className="w-full" onClick={signInAgain}>Sign in with another account</Button>
              : <TextLink href="/account/organizations">Go to my organizations</TextLink>}
          </div>
        )}
      </div>
    </SignInFrame>
  )
}
