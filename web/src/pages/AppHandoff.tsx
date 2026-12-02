import { useEffect, useRef, useState } from 'react'
import { CardHeader } from '@/components/soft/soft-kit'
import { CheckCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { HANDOFF_OPEN_MS, handoffView, heldHandoff } from '@/lib/app-handoff'
import { useClientBranding } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import { getOAuthParams } from '@/lib/oauth'

/**
 * /signed-in: where a desktop app's sign-in ends (lib/app-handoff.ts).
 * It says the sign-in worked and opens the app: once on arrival, which the browser may allow or question, and on
 * the button, which is a real click. The link with the code is only in memory, so a reload or a direct visit says
 * the sign-in is finished and offers nothing to open.
 */
export function AppHandoff() {
  const [held] = useState(heldHandoff)
  const name = useClientBranding(held?.clientId ?? getOAuthParams().clientId)?.name ?? ''
  const [now, setNow] = useState(() => Date.now())
  const [opened, setOpened] = useState(false)
  const view = handoffView(held, now)
  const tried = useRef(false)

  useEffect(() => {
    if (!held || tried.current || handoffView(held, Date.now()) === 'expired') return
    tried.current = true
    window.location.href = held.url
  }, [held])

  // The code lives five minutes: stop offering it just before.
  useEffect(() => {
    if (!held || view !== 'open') return
    const timer = window.setTimeout(() => setNow(Date.now()), Math.max(0, held.at + HANDOFF_OPEN_MS - Date.now()))
    return () => window.clearTimeout(timer)
  }, [held, view])

  const open = () => {
    if (!held) return
    setOpened(true)
    window.location.href = held.url
  }

  const app = { app: name || tr('handoff.the_app', "the app") }
  const openButton = (
    <Button type="button" className="w-full" onClick={open}>
      {tr('handoff.open_app', "Open {app}", app)}
    </Button>
  )

  return (
    <SignInFrame page="sign-in">
      <div className="text-center" role="status" aria-live="polite">
        {view === 'open' ? (
          <>
            <div className="mx-auto mb-4 flex size-16 items-center justify-center rounded-full bg-[var(--lx-success-soft)]">
              <CheckCircle size={28} className="text-[var(--lx-success-fg)]" aria-hidden />
            </div>
            <CardHeader
              title={tr('handoff.signed_in', "You're signed in")}
              state="success"
              subtitle={opened ? tr('handoff.close_tab', "You can close this tab.") : tr('handoff.opening_app', "Opening {app}…", app)}
              className="mb-6"
            />
            {openButton}
            <p className="m-0 mt-4 text-label leading-5 text-[var(--lx-fg-muted)]">
              {tr('handoff.browser_may_ask', "Your browser may ask to open {app}. Choose Open.", app)}
            </p>
          </>
        ) : view === 'refused' ? (
          <>
            <CardHeader
              title={tr('handoff.returning', "Returning to {app}", app)}
              subtitle={tr('handoff.refused', "The sign-in didn't go ahead. You can try again from {app}.", app)}
              className="mb-6"
            />
            {openButton}
          </>
        ) : view === 'expired' ? (
          <>
            <CardHeader
              title={tr('handoff.expired', "This sign-in has expired")}
              subtitle={tr('handoff.expired_body', "Sign in again from {app}.", app)}
              className="mb-0"
            />
          </>
        ) : (
          <>
            <CardHeader
              title={tr('handoff.finished', "This sign-in is finished")}
              subtitle={name
                ? tr('handoff.go_back_to_app', "Go back to {app} to continue.", app)
                : tr('handoff.go_back', "Go back to the app you were signing in to.")}
              className="mb-0"
            />
          </>
        )}
      </div>
    </SignInFrame>
  )
}
