import { useEffect, useRef, type ReactNode, type RefObject } from 'react'
import { AuthPitch } from '@/components/auth/AuthPitch'
import { IndiaMap } from '@/components/auth/IndiaMap'
import { PixelOpd } from '@/components/auth/PixelOpd'
import { Maya } from '@/components/maya/Maya'
import type { AssistantState } from '@/components/maya/engine'
import { isClinicClient } from '@/lib/client-config'
import { getOAuthParams } from '@/lib/oauth'
import { cn } from '@/lib/utils'
import logo from '@/assets/treato-logo-blue-sm.webp'
import '@/styles/signin-frame.css'

/** Maya on the card: her pose, what she says (optional) and where she looks (degrees; unset follows the pointer). */
export interface FrameMaya {
  state: AssistantState
  line?: string
  look?: { x: number; y: number }
}

const HELP_URL = 'https://treatoapp.com/help'
const LINKS = [
  ['Privacy', 'https://treatoapp.com/privacy'],
  ['Terms', 'https://treatoapp.com/terms'],
] as const

/** City labels the card or the pitch would cover step aside, so none peeks out half-hidden or sits on text. */
function useClearCities(card: RefObject<HTMLDivElement | null>) {
  useEffect(() => {
    let raf = 0
    const check = () => {
      raf = 0
      const c = card.current?.getBoundingClientRect()
      if (!c) return
      const blocks = [c, document.querySelector('.sf__pitch')?.getBoundingClientRect()].filter(
        (r): r is DOMRect => !!r && r.width > 0,
      )
      const pad = 12
      document.querySelectorAll<HTMLElement>('.india__city').forEach((el) => {
        const r = el.getBoundingClientRect()
        const under = blocks.some((b) => r.right > b.left - pad && r.left < b.right + pad && r.bottom > b.top - pad && r.top < b.bottom + pad)
        el.classList.toggle('is-under', under)
      })
    }
    const on = () => {
      if (!raf) raf = requestAnimationFrame(check)
    }
    const ro = new ResizeObserver(on)
    if (card.current) ro.observe(card.current)
    addEventListener('resize', on)
    on()
    return () => {
      ro.disconnect()
      removeEventListener('resize', on)
      cancelAnimationFrame(raf)
    }
  }, [card])
}

/**
 * The hosted sign-in frame: the one card around sign-in, consent, device, OTP, recovery, link and status pages, in
 * treato-clinic's approved language (founder, 28 Oct 2026: "this is really good we keep it"). One raised card on
 * the home page's grained sky, a pixel clinic across its top, Maya sitting on its edge and India in dots behind
 * it. The page is light whatever the theme (`.website-light`). Clinic clients (`treato-clinic`,
 * `treato-clinic-desktop`) also get the clinic's day beside the card from 880px; every other app gets the card
 * centred on the same sky, with no pitch.
 *
 * The page inside owns its heading and its one primary action, and stays calm: plain copy, no wrap. The form
 * parts take treato-website's /login look from signin-frame.css.
 *
 * `size="wide"` is for the consent and device pages, which list what an app asks for.
 */
export function SignInFrame({
  children,
  size = 'default',
  footer = true,
  maya = { state: 'hello' },
  className,
}: {
  children: ReactNode
  size?: 'default' | 'wide'
  /** The © / Privacy / Terms row at the foot of the page. */
  footer?: boolean
  maya?: FrameMaya
  className?: string
}) {
  const card = useRef<HTMLDivElement>(null)
  useClearCities(card)
  const clinic = isClinicClient(getOAuthParams().clientId)

  return (
    <div className="website-light soft sf" data-clinic={clinic ? '' : undefined}>
      <header className="sf__bar">
        <a href="https://treatoapp.com" className="flex items-center" aria-label="Treato home">
          <img src={logo} alt="Treato" width={1653} height={952} className="h-9 w-auto" />
        </a>
        <a href={HELP_URL} target="_blank" rel="noopener" className="sf__help">
          Need help?
        </a>
      </header>

      <main className="sf__main">
        {clinic ? <AuthPitch name="Treato Clinic" /> : null}

        <div className="sf__side">
          <div className="sf__india" aria-hidden>
            <IndiaMap className="sf__india-map" />
          </div>
          <div className={cn('sf__wrap', size === 'wide' && 'sf__wrap--wide')}>
            <div className="sf__maya">
              <Maya state={maya.state} size={92} look={maya.look} followPointer={!maya.look} label="Maya" />
              {maya.line ? (
                <p key={maya.line} className="sf__say" role="status">
                  {maya.line}
                </p>
              ) : null}
            </div>

            <div ref={card} className={cn('sf__card', className)}>
              <div className="sf__scene" aria-hidden>
                <PixelOpd className="pixel sf__pixel" />
              </div>
              {children}
            </div>
          </div>
        </div>
      </main>

      {footer ? (
        <footer className="sf__foot">
          <span>© {new Date().getFullYear()} Treato</span>
          <nav aria-label="Help and legal" className="flex items-center gap-5">
            <a href={HELP_URL} target="_blank" rel="noopener">
              Help
            </a>
            {LINKS.map(([label, href]) => (
              <a key={label} href={href} target="_blank" rel="noopener">
                {label}
              </a>
            ))}
          </nav>
        </footer>
      ) : null}
    </div>
  )
}
