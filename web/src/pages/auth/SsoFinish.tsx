import { useEffect, useRef, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { useNavigate } from 'react-router'
import { Building2 } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { useProductName } from '@/lib/product'
import { StatusCard, StatusLink } from '@/components/StatusCard'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Notice } from '@/components/soft/soft-kit'
import { IconBadge, NoticeLink, SecurityNotice, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import { startWebSession } from '@/lib/api'
import {
  acceptTerms, consumeSsoHandoff, fetchRequiredTerms, type PendingTerms, type SsoHandoff,
} from '@/lib/api-helpers'
import {
  completeOAuthFlow, endSsoFlow, followOAuthResult, readSsoFlow, type SsoFlow,
} from '@/lib/oauth'
import { postSignInPath, safeReturnTo, signInPath, ssoRestartPath } from '@/lib/returnTo'
import { parseSsoHash, ssoErrorText, ssoNotFinished } from '@/lib/ssoErrors'
import { tr, trNodes } from '@/lib/i18n'
import { describeError, errorCode } from '@/lib/errors'

/**
 * `/sign-in/sso`: where an organization sign-in comes back to. The fragment says what
 * happened: `#h=` a finished sign-in to pick up, `#e=` a refusal with a public code, and `#p=` (which belongs on the
 * confirm page) is passed on. The secret never leaves the fragment and the address bar: it is scrubbed as soon as
 * it is read, and it is spent on one call that the server answers once.
 *
 * Finishing: the page sends `use: "auto"` and the `flow_id` of the OAuth request this tab parked before it left for
 * the IdP (`readSsoFlow`), and the server chooses on the handoff it spends:
 * - an access token and no refresh token: this tab's own sign-in, and the app's request is completed with it;
 *   another tab's sign-in answers `409 handoff_other_tab` and never finishes this one;
 * - a refresh-token pair: a web session. A sign-in the person started here finishes at once; one that started at
 *   the organization's portal waits for a click, and says when it would replace another account.
 */

type View =
  | { kind: 'working' }
  | { kind: 'error'; title: string; message: string; flow: SsoFlow | null }
  | { kind: 'continue'; handoff: SsoHandoff; flow: SsoFlow | null }
  | { kind: 'terms'; terms: PendingTerms; token: string; flow: SsoFlow & { oauth: NonNullable<SsoFlow['oauth']> } }

function anotherTab(): Pick<Extract<View, { kind: 'error' }>, 'title' | 'message'> {
  return {
    title: tr('sso.another_tab', "Sign-in finished in another tab"),
    message: tr('sso.another_tab_body', "This sign-in belongs to another tab or window. Go back to it, or sign in again here."),
  }
}

function failed(code: string, flow: SsoFlow | null): View {
  return { kind: 'error', title: ssoNotFinished(), message: ssoErrorText(code), flow }
}

/** Open the signed-in account pages: the page the sign-in was for, else the usual place. A full load. */
function openAccount(flow: SsoFlow | null): void {
  endSsoFlow()
  window.location.replace(safeReturnTo(flow?.returnTo) ?? postSignInPath())
}

export function SsoFinish() {
  const productName = useProductName()
  const navigate = useNavigate()
  const [view, setView] = useState<View>({ kind: 'working' })
  const [termsAccepted, setTermsAccepted] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const started = useRef(false)

  useEffect(() => {
    // Run once: a second run (the dev double mount) would find the fragment gone and the handoff spent.
    if (started.current) return
    started.current = true
    const hash = parseSsoHash(window.location.hash)
    // Out of the address bar and the history entry at once.
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`)
    const flow = readSsoFlow()

    if (hash.kind === 'error') {
      endSsoFlow()
      setView(failed(hash.code, flow))
      return
    }
    if (hash.kind === 'proof') {
      navigate(`/sign-in/sso-confirm#p=${hash.secret}`, { replace: true })
      return
    }
    if (hash.kind === 'none') {
      setView(failed('invalid_handoff', flow))
      return
    }
    void pickUp(hash.secret, flow)
  }, [navigate])

  async function pickUp(secret: string, flow: SsoFlow | null) {
    // The server chooses from the row it spends (it alone knows who started the sign-in): an access token only when
    // it is the one this tab's parked OAuth request started, else the pair for a web session.
    let handoff: SsoHandoff
    try {
      handoff = await consumeSsoHandoff(secret, 'auto', flow?.oauth ? flow.flowId : undefined)
    } catch (err) {
      endSsoFlow()
      const code = errorCode(err) ?? ''
      if (code === 'handoff_other_tab') {
        setView({ kind: 'error', ...anotherTab(), flow })
        return
      }
      setView(failed(/^[a-z_]{1,64}$/.test(code) ? code : 'sso_failed', flow))
      return
    }

    if (!handoff.refresh_token) {
      if (!flow?.oauth || handoff.initiated !== 'sp' || handoff.flow_id !== flow.flowId) {
        endSsoFlow()
        setView({ kind: 'error', ...anotherTab(), flow })
        return
      }
      await finishApp(handoff.access_token, { ...flow, oauth: flow.oauth })
      return
    }

    // A sign-in this tab did not start, for a request this tab knows nothing about.
    if (handoff.flow_id && flow && handoff.flow_id !== flow.flowId) {
      endSsoFlow()
      setView({ kind: 'error', ...anotherTab(), flow })
      return
    }
    if (handoff.initiated === 'idp') {
      setView({ kind: 'continue', handoff, flow })
      return
    }
    await finishWeb(handoff, flow)
  }

  async function finishWeb(handoff: SsoHandoff, flow: SsoFlow | null) {
    try {
      await startWebSession(handoff.access_token, handoff.refresh_token || '')
      openAccount(flow)
    } catch (err) {
      endSsoFlow()
      setView({ kind: 'error', title: ssoNotFinished(), message: describeError(err), flow })
    }
  }

  async function finishApp(accessToken: string, flow: SsoFlow & { oauth: NonNullable<SsoFlow['oauth']> }) {
    const terms = await fetchRequiredTerms(accessToken, flow.oauth.clientId)
    if (terms) {
      setView({ kind: 'terms', terms, token: accessToken, flow })
      return
    }
    await completeApp(accessToken, flow)
  }

  async function completeApp(accessToken: string, flow: SsoFlow & { oauth: NonNullable<SsoFlow['oauth']> }) {
    try {
      const redirectUrl = await completeOAuthFlow(accessToken, flow.oauth)
      endSsoFlow()
      // As UniversalLogin does: consent is opened in the app with the token held in memory, every other outcome
      // is the app's redirect URI.
      followOAuthResult(redirectUrl, accessToken, navigate)
    } catch (err) {
      // The server asks for the terms before it issues a code: show the terms step, then finish again.
      if (errorCode(err) === 'terms_required') {
        const terms = await fetchRequiredTerms(accessToken, flow.oauth.clientId)
        if (terms) {
          setTermsAccepted(false)
          setPending(false)
          setView({ kind: 'terms', terms, token: accessToken, flow })
          return
        }
      }
      endSsoFlow()
      setView({ kind: 'error', title: ssoNotFinished(), message: describeError(err), flow })
    }
  }

  if (view.kind === 'working') return <StatusCard page="sign-in" status="loading" title={tr('sso.finishing', "Finishing single sign-on…")} />

  if (view.kind === 'error') {
    return (
      <StatusCard page="sign-in"
        status="error"
        title={view.title}
        message={view.message}
        action={<StatusLink href={ssoRestartPath(view.flow)}>{tr('ul.sign_in', "Sign in")}</StatusLink>}
      />
    )
  }

  if (view.kind === 'terms') {
    const { terms, token, flow } = view
    const accept = async (e: React.FormEvent) => {
      e.preventDefault()
      if (!termsAccepted) { setError(tr('ul.tick_the_box_to_continue', "Tick the box to continue")); return }
      setPending(true)
      setError('')
      try {
        await acceptTerms(token)
        await completeApp(token, flow)
      } catch (err) {
        setError(describeError(err))
        setPending(false)
      }
    }
    return (
      <SignInFrame page="sign-in">
        <StepHeader title={tr('ul.before_you_continue', "Before you continue")}>
          {tr('sso.app_needs_terms', "The app needs you to accept its terms of service and privacy policy.")}
        </StepHeader>
        <form onSubmit={accept} className="flex flex-col gap-5">
          <NoticeLink href={terms.body_url}>
            {terms.title ?? tr('ul.terms_and_privacy', "Terms of service and privacy policy")}
          </NoticeLink>
          <label className="flex cursor-pointer items-start gap-3 text-body leading-5 text-[var(--lx-fg)]">
            <Checkbox checked={termsAccepted} onCheckedChange={(v) => setTermsAccepted(v === true)} className="mt-px size-5 rounded-md" />
            <span>{tr('ul.i_have_read_and_accept_them', "I have read and accept them")}</span>
          </label>
          <ErrorMessage error={error} />
          <SubmitButton pending={pending} busy={tr('ul.continuing', "Continuing…")}>{tr('ul.continue', "Continue")}</SubmitButton>
        </form>
      </SignInFrame>
    )
  }

  // The organization's portal started this sign-in: nothing happens until the person says so.
  const { handoff, flow } = view
  const go = async () => {
    setPending(true)
    await finishWeb(handoff, flow)
  }
  return (
    <SignInFrame page="sign-in">
      <IconBadge><Building2 aria-hidden /></IconBadge>
      <StepHeader title={tr('sso.continue_to', "Continue to {product}?", { product: productName })}>
        {trNodes('sso.continue_as', "Continue as {email} from {org}.", {
          email: <strong className="font-semibold text-[var(--lx-fg)]">{handoff.account.email_masked}</strong>,
          org: handoff.account.org_name,
        })}
      </StepHeader>
      <div className="flex flex-col gap-5">
        {handoff.replaces_other_account && (
          <SecurityNotice>
            <Notice tone="warning">
              {tr('sso.replaces_account', "This browser is signed in to a different account. Continuing signs that account out.")}
            </Notice>
          </SecurityNotice>
        )}
        <SubmitButton type="button" pending={pending} busy={tr('ul.continuing', "Continuing…")} onClick={go}>{tr('ul.continue', "Continue")}</SubmitButton>
        <p className="m-0 text-center">
          <TextLink href={signInPath()}>{tr('sso.not_you', "Not you? Sign in another way")}</TextLink>
        </p>
      </div>
    </SignInFrame>
  )
}
