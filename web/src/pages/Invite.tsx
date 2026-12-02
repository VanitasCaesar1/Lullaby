import { useRef } from 'react'
import { Navigate, useLocation, useNavigate, useParams } from 'react-router'
import { FLOWS, invitationFlow } from '@/flows'
import { readHistoryState } from '@/flows/engine'
import { useFlow } from '@/flows/useFlow'
import { FlowFrame } from '@/pages/auth/FlowFrame'
import { getOAuthParams } from '@/lib/oauth'

/**
 * Landing page of an organization invitation email (`/invite/:token`). It runs the `invitation` flow
 * (flows/invitation.ts): signed out, the token is parked and the person goes to sign in, which returns here; signed
 * in, the invitation is accepted and the person may switch to the organization.
 */
export function Invite() {
  const { token = '' } = useParams()
  const navigate = useNavigate()
  // A refresh or Back onto this page finds the invitation already taken (the token works once): nothing to wait for,
  // so the person goes to their organizations.
  const revisited = useRef(readHistoryState(useLocation().state, FLOWS) !== null)
  const handle = useFlow(invitationFlow, {
    oauth: getOAuthParams(),
    data: { invitation: { token } },
    page: 'invitation',
    // Signed out: the sign-in page is in this app, so the router takes the person there.
    leave: (url) => navigate(url, { replace: true }),
  })
  if (revisited.current) return <Navigate to="/account/organizations" replace />
  return <FlowFrame handle={handle} />
}
