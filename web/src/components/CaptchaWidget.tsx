import { useEffect, useRef, useState } from 'react'
import { fetchCaptchaConfig, loadTurnstile, type CaptchaConfig } from '@/lib/api-helpers'
import { captchaPending, runWithCaptcha } from '@/lib/captcha-gate'
import { tr } from '@/lib/i18n'

export { captchaPending }

/**
 * The captcha for a page that is not the login page: the public config, the refs the widget writes
 * into, and `run` to spend a token on a gated request (`runWithCaptcha`). `captcha` is null while
 * the provider is off, so a page mounts `<CaptchaWidget>` only when it is set.
 */
export function useCaptchaGate() {
  const [captcha, setCaptcha] = useState<CaptchaConfig | null>(null)
  const tokenRef = useRef('')
  const widgetRef = useRef<string | undefined>(undefined)
  useEffect(() => { void fetchCaptchaConfig().then(setCaptcha) }, [])
  const run = <T,>(call: (token?: string) => Promise<T>) =>
    runWithCaptcha(
      {
        enabled: !!captcha,
        tokenRef,
        reset: () => { if (widgetRef.current) window.turnstile?.reset(widgetRef.current) },
      },
      call,
    )
  return { captcha, tokenRef, widgetRef, run }
}

/**
 * Cloudflare Turnstile widget. Mounted only while the public sign-in experience says
 * turnstile. Each mount starts with no token; the widget writes a fresh one into `tokenRef`.
 * A token is single use, so the page resets the widget after every gated request.
 */
export function CaptchaWidget({ siteKey, tokenRef, widgetRef }: {
  siteKey: string
  tokenRef: React.MutableRefObject<string>
  widgetRef: React.MutableRefObject<string | undefined>
}) {
  const boxRef = useRef<HTMLDivElement>(null)
  const [unavailable, setUnavailable] = useState(false)

  useEffect(() => {
    let cancelled = false
    tokenRef.current = ''
    loadTurnstile()
      .then((turnstile) => {
        if (cancelled || !boxRef.current) return
        widgetRef.current = turnstile.render(boxRef.current, {
          sitekey: siteKey,
          theme: 'auto',
          size: 'flexible',
          callback: (token) => { tokenRef.current = token; setUnavailable(false) },
          'expired-callback': () => { tokenRef.current = '' },
          'error-callback': () => { tokenRef.current = ''; setUnavailable(true) },
        })
      })
      .catch(() => { if (!cancelled) setUnavailable(true) })
    return () => {
      cancelled = true
      tokenRef.current = ''
      if (widgetRef.current) {
        try { window.turnstile?.remove(widgetRef.current) } catch { /* already gone */ }
        widgetRef.current = undefined
      }
    }
  }, [siteKey])

  return (
    <div>
      <div ref={boxRef} className="min-h-[65px]" aria-label={tr('captcha.label', "Security check")} />
      {unavailable && (
        <p className="m-0 mt-2 text-body-sm text-[var(--lx-fg-muted)]" role="status">
          {tr('captcha.unavailable', "Couldn't load the security check. Reload the page to try again.")}
        </p>
      )}
    </div>
  )
}
