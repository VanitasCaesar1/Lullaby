/**
 * What the step components share: the operator's words for a key, the slide a step arrives with, the countdown notice
 * and the rule "clear a secret when a refusal arrives, keep it when the network failed" (§1.5).
 */
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Notice } from '@/components/soft/soft-kit'
import { CaptchaWidget } from '@/components/CaptchaWidget'
import type { FlowContext, StepCaptcha, StepProps, StepStatus } from '@/flows/types'
import { brandText, useBrand } from '@/lib/branding'
import { tr } from '@/lib/i18n'

/** The operator's words for a key (console Branding), else the default: `t(key, english)`. */
export function useStepText(ctx: FlowContext): (key: string, fallback: string) => string {
  const brand = useBrand(ctx.oauth.clientId)
  return (key, fallback) => brandText(brand, key, fallback)
}

/** The step's wrapper: it arrives with the slide for the way the person came. */
export function StepBody({ direction, children }: { direction: StepProps['direction']; children: ReactNode }) {
  return <div className={direction === 'forward' ? 'animate-slide-left' : 'animate-slide-right'}>{children}</div>
}

/** The security check, on the steps whose call the server gates. */
export function Captcha({ captcha }: { captcha: StepCaptcha }) {
  return captcha.config ? <CaptchaWidget siteKey={captcha.config.siteKey} tokenRef={captcha.tokenRef} widgetRef={captcha.widgetRef} /> : null
}

/**
 * "Too many attempts. Try again in 12s": the countdown after a rate limit or a locked account. It is announced at its
 * start and at 10 seconds, not every second: the visible text is hidden from assistive technology and a separate live
 * line carries the announcements.
 */
export function LockoutNotice({ lockout, t }: { lockout: StepStatus['lockout']; t: (key: string, fallback: string) => string }) {
  const [said, setSaid] = useState('')
  const first = useRef(0)
  const seconds = lockout?.seconds ?? 0
  const rateLimit = lockout?.rateLimit ?? false
  const words = (s: number) =>
    `${rateLimit ? t('ul.too_many_attempts', "Too many attempts.") : t('ul.account_locked', "Account locked.")} ${tr('ul.try_again_in_seconds', "Try again in {s}s", { s })}`
  useEffect(() => {
    if (!lockout) {
      first.current = 0
      setSaid('')
      return
    }
    if (first.current === 0) first.current = lockout.seconds
    if (lockout.seconds === first.current || lockout.seconds === 10) setSaid(words(lockout.seconds))
    // `words` reads only `rateLimit` and `t`, which do not change while a countdown runs.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lockout?.seconds, !!lockout])
  if (!lockout) return null
  return (
    <div data-lx-part="security">
      <div aria-hidden><Notice tone="warning">{words(seconds)}</Notice></div>
      <p role="alert" className="sr-only">{said}</p>
    </div>
  )
}

/** A multi-line error (the password policy's rules) as a list, else the text. */
export function errorBody(error: string): ReactNode {
  return error.includes('\n')
    ? <ul className="m-0 list-disc space-y-1 pl-4">{error.split('\n').map((e, i) => <li key={i}>{e}</li>)}</ul>
    : error
}

/**
 * Empty a secret field when a refusal arrives (a wrong password or code), but not when the network failed: the person
 * keeps what they typed and retries.
 */
export function useClearOnRefusal(status: StepStatus, clear: () => void): void {
  const seen = useRef(status.failures)
  useEffect(() => {
    if (status.failures === seen.current) return
    seen.current = status.failures
    if (!status.network) clear()
    // `clear` is a setter.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.failures])
}

/** What each scope lets the app do, in the page's language (the consent and device pages). */
export function scopeDescriptions(): Record<string, string> {
  return {
    openid: tr('scope.openid', "Verify your identity"),
    profile: tr('scope.profile', "View your name and profile picture"),
    email: tr('scope.email', "View your email address"),
    phone: tr('scope.phone', "View your phone number"),
    offline_access: tr('scope.offline_access', "Stay signed in"),
  }
}
