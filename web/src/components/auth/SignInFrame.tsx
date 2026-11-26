import type { ReactNode } from 'react'
import { Logo } from '@/components/Logo'
import { useApplyBranding, useClientBranding } from '@/lib/branding'
import { getOAuthParams } from '@/lib/oauth'
import { cn } from '@/lib/utils'
import '@/styles/signin-frame.css'

/**
 * The hosted sign-in frame: the one card around sign-in, consent, device, OTP, recovery, link and status pages.
 *
 * Above the card: the signing-in app's logo when its branding has one, else the product mark and name. The app's
 * `login_message` sits between them. Below: the app's privacy policy and terms, when it has them. The app's
 * colours, stylesheet and icon apply while the frame is shown (lib/branding.ts). Without an app (a person signing
 * in to their account) it is Lullaby's default look.
 *
 * The page inside owns its heading and its one primary action, and stays calm: plain copy, no wrap.
 *
 * `size="wide"` is for the consent and device pages, which list what an app asks for.
 */
export function SignInFrame({
  children,
  size = 'default',
  footer = true,
  className,
}: {
  children: ReactNode
  size?: 'default' | 'wide'
  /** The app's Privacy / Terms row at the foot of the page. */
  footer?: boolean
  className?: string
}) {
  const branding = useClientBranding(getOAuthParams().clientId)
  useApplyBranding(branding)
  const links = [
    ['Privacy', branding?.privacyPolicyUrl],
    ['Terms', branding?.termsUrl],
  ].filter((l): l is [string, string] => !!l[1])

  return (
    <div className="soft sf">
      <main className="sf__main">
        <div className={cn('sf__wrap', size === 'wide' && 'sf__wrap--wide')}>
          <div className="sf__brand">
            {branding?.logoUrl ? (
              <img src={branding.logoUrl} alt={branding.name} className="sf__logo" referrerPolicy="no-referrer" />
            ) : (
              <Logo />
            )}
          </div>
          {branding?.loginMessage ? <p className="sf__message">{branding.loginMessage}</p> : null}

          <div className={cn('sf__card', className)}>{children}</div>
        </div>
      </main>

      {footer && links.length > 0 ? (
        <footer className="sf__foot">
          <nav aria-label="Legal" className="flex items-center gap-5">
            {links.map(([label, href]) => (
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
