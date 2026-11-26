import { useEffect, useRef, useState } from 'react'
import { CheckCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { HANDOFF_OPEN_MS, desktopApp, handoffView, heldHandoff } from '@/lib/app-handoff'
import { getOAuthParams } from '@/lib/oauth'

/**
 * /signed-in: where a desktop app's sign-in ends (lib/app-handoff.ts, docs/designs/native-app-sign-in-handoff.md).
 * It says the sign-in worked and opens the app: once on arrival, which the browser may allow or question, and on
 * the button, which is a real click. The link with the code is only in memory, so a reload or a direct visit says
 * the sign-in is finished and offers nothing to open.
 */
export function AppHandoff() {
  const [held] = useState(heldHandoff)
  const app = desktopApp(held?.clientId ?? getOAuthParams().clientId)
  const name = app?.name ?? ''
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

  const appName = name || 'the app'
  const openButton = (
    <Button type="button" className="w-full" onClick={open}>
      Open {appName}
    </Button>
  )

  return (
    <SignInFrame maya={{ state: view === 'open' ? 'cheer' : 'hello' }}>
      <div className="text-center" role="status" aria-live="polite">
        {view === 'open' ? (
          <>
            <div className="mx-auto mb-4 flex size-16 items-center justify-center rounded-full bg-[var(--c-positive-surface)]">
              <CheckCircle size={28} className="text-[var(--c-positive)]" aria-hidden />
            </div>
            <h1 className="m-0 mb-2 text-[26px] font-semibold leading-8 tracking-tight">You're signed in</h1>
            <p className="m-0 mb-6 text-[15px] leading-6 text-[var(--soft-ink-2)]">
              {opened ? 'You can close this tab.' : `Opening ${appName}…`}
            </p>
            {openButton}
            <p className="m-0 mt-4 text-[13px] leading-5 text-[var(--soft-muted)]">
              Your browser may ask to open {appName}. Choose Open.
            </p>
            {app ? (
              <p className="m-0 mt-2 text-[13px] leading-5 text-[var(--soft-muted)]">
                Don't have {app.name}?{' '}
                <a
                  href={app.downloadUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="font-semibold text-[var(--primary-text)] hover:underline"
                >
                  Download it
                </a>
              </p>
            ) : null}
          </>
        ) : view === 'refused' ? (
          <>
            <h1 className="m-0 mb-2 text-[26px] font-semibold leading-8 tracking-tight">Returning to {appName}</h1>
            <p className="m-0 mb-6 text-[15px] leading-6 text-[var(--soft-ink-2)]">
              The sign-in didn't go ahead. You can try again from {appName}.
            </p>
            {openButton}
          </>
        ) : view === 'expired' ? (
          <>
            <h1 className="m-0 mb-2 text-[26px] font-semibold leading-8 tracking-tight">This sign-in has expired</h1>
            <p className="m-0 text-[15px] leading-6 text-[var(--soft-ink-2)]">
              In {appName}, press Sign in again.
            </p>
          </>
        ) : (
          <>
            <h1 className="m-0 mb-2 text-[26px] font-semibold leading-8 tracking-tight">This sign-in is finished</h1>
            <p className="m-0 text-[15px] leading-6 text-[var(--soft-ink-2)]">
              {name ? `Go back to ${name} to continue.` : 'Go back to the app you were signing in to.'}
            </p>
          </>
        )}
      </div>
    </SignInFrame>
  )
}
