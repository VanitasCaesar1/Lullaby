import { useEffect, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { Languages } from 'lucide-react'
import { LogoMark } from '@/components/Logo'
import { LOCALE_NAMES, LOCALES, setLocale, tr, useLocale, type Locale } from '@/lib/i18n'
import { brandText, frameVars, hasOwnGreys, useBrand, useBrandOrganization, type Brand } from '@/lib/branding'
import { pageLabelOf, usePageTitle } from '@/lib/document-title'
import { getOAuthParams } from '@/lib/oauth'
import type { PageId } from '@/lib/pages'
import { safeUrl } from '@/lib/safeUrl'
import { cn } from '@/lib/utils'
import '@/styles/signin-frame.css'

/**
 * The hosted sign-in frame: the one card around sign-in, consent, device, OTP, recovery, link and status pages, in the
 * brand's look (lib/branding.ts): the deployment's, or the signing-in app's over it.
 *
 * Above the card: the brand's logo (a dark-theme logo on dark), else its icon or the product mark, with the name. The
 * login message sits between them. Below: support, privacy and terms links, and "Powered by Lullaby" unless the brand
 * turns it off. The layout is the brand's: one centred card, a split page with a panel (the background image or the
 * brand colour), or the image behind the whole page. Corners, button style and font follow the brand too, through the
 * variables and `data-*` attributes on the frame (styles/signin-frame.css), never on <html>, so nothing leaks to the
 * account pages or the console. The brand's custom stylesheets apply while the frame is shown.
 *
 * The part API for custom CSS (docs/designs/design-system.md, section 6): every part of the card's anatomy carries
 * `data-lx-part` (`root`, `page`, `panel`, `card-box`, `logo`, `card`, `card-body`, `card-footer`, `footer-link`,
 * `language-picker`, `legal` here; `card-header`, `title`, `subtitle`, `field`, `label`, `input`, `hint`, `error`,
 * `button`, `divider`, `alt-methods` and `security` in the parts inside), with `data-lx-state` and `data-lx-variant`
 * where they apply. The frame also carries the brand's `data-layout`, `data-corners`, `data-buttons`, `data-density`,
 * `data-elevation` and `data-motion`. The `.sf__*` classes are Lullaby's own and not part of the contract. The older
 * `[data-brand-part]` hooks stay for one release, so a stylesheet saved under contract 1 keeps working.
 *
 * `page` is the page's public id (`lib/pages.ts`, `data-lx-page` on the root, so custom CSS can scope a part with
 * `[data-lx-page="sign-in"] [data-lx-part="panel"]`); `step` is the internal step id of the flow that is running
 * (`data-lx-step` on the card, for the browser suite; not public and free to change).
 *
 * `brand` and `preview` are for the console's live preview: the frame then shows that brand and changes nothing
 * outside itself (no title, icon, stylesheet or theme).
 */
export function SignInFrame({
  children,
  size = 'default',
  footer = true,
  className,
  brand: given,
  preview = false,
  page,
  step,
}: {
  children: ReactNode
  size?: 'default' | 'wide'
  /** The support, privacy and terms row at the foot of the page. */
  footer?: boolean
  className?: string
  brand?: Brand
  preview?: boolean
  /** The page's public id, set on the root as `data-lx-page`. */
  page?: PageId
  /** The running flow's step id, set on the card as `data-lx-step`. Internal. */
  step?: string
}) {
  const org = useBrandOrganization()
  const loaded = useBrand(given ? '' : getOAuthParams().clientId, given ? '' : org)
  const b = given ?? loaded
  const live = !preview
  const { pathname } = useLocation()
  usePageTitle(live ? pageLabelOf(pathname) : null, live ? b.name : '')
  useBrandOnDocument(live ? b : null)

  const links = [
    [brandText(b, 'footer.support', 'Help'), safeUrl(b.supportUrl)],
    [brandText(b, 'footer.privacy', 'Privacy'), safeUrl(b.privacyUrl)],
    [brandText(b, 'footer.terms', 'Terms'), safeUrl(b.termsUrl)],
  ].filter((l): l is [string, string] => !!l[1])
  const panel = b.layout === 'split'

  return (
    <div
      className={cn('soft sf', preview && 'sf--preview')}
      data-branded=""
      data-lx-part="root"
      data-lx-page={page}
      data-brand-part="page"
      data-layout={b.layout}
      data-corners={b.corners}
      data-buttons={b.buttonStyle}
      data-density={b.density}
      data-own-greys={hasOwnGreys(b) ? '' : undefined}
      data-elevation={b.elevation}
      data-motion={b.motion}
      data-image={b.backgroundImageUrl ? '' : undefined}
      style={frameVars(b)}
    >
      {panel ? (
        <div className="sf__panel" data-lx-part="panel" data-brand-part="panel" aria-hidden>
          {b.backgroundImageUrl ? null : <p className="sf__panel-name">{b.loginMessage ?? b.name}</p>}
        </div>
      ) : null}
      <div className="sf__side">
        <main className="sf__main" data-lx-part="page">
          <div className={cn('sf__wrap', size === 'wide' && 'sf__wrap--wide')} data-lx-part="card-box">
            <div className="sf__brand" data-lx-part="logo" data-brand-part="logo">
              <BrandLogo brand={b} />
            </div>
            {b.loginMessage && !(panel && !b.backgroundImageUrl) ? (
              <p className="sf__message" data-lx-part="message" data-brand-part="message">{b.loginMessage}</p>
            ) : null}

            <div className={cn('sf__card', className)} data-lx-part="card" data-lx-step={step} data-brand-part="card">
              <div data-lx-part="card-body">{children}</div>
            </div>
          </div>
        </main>

        {footer && (links.length > 0 || b.showPoweredBy || live) ? (
          <footer className="sf__foot" data-lx-part="card-footer" data-brand-part="footer">
            {live ? <LanguagePicker /> : null}
            {links.length > 0 ? (
              <nav aria-label={tr('frame.legal', 'Legal')} className="flex items-center gap-5">
                {links.map(([label, href]) => (
                  <a key={label} href={href} target="_blank" rel="noopener" data-lx-part="footer-link">
                    {label}
                  </a>
                ))}
              </nav>
            ) : null}
            {b.showPoweredBy ? <span className="sf__powered" data-lx-part="legal" data-brand-part="powered-by">{tr('frame.powered_by', 'Powered by Lullaby')}</span> : null}
          </footer>
        ) : null}
      </div>
    </div>
  )
}

/**
 * The language of the hosted pages (lib/i18n.ts): each language in its own name. The choice is kept in this browser and
 * sent with every request, so the codes and links mailed from here are in it too.
 */
function LanguagePicker() {
  const locale = useLocale()
  return (
    <label className="sf__lang inline-flex items-center gap-1.5" data-lx-part="language-picker" data-brand-part="language">
      <Languages aria-hidden className="size-4" />
      <span className="sr-only">{tr('frame.language', 'Language')}</span>
      <select
        value={locale}
        onChange={(e) => setLocale(e.target.value as Locale)}
        className="cursor-pointer rounded-full border-0 bg-transparent py-1 text-label text-inherit outline-none"
      >
        {LOCALES.map((l) => (
          <option key={l} value={l} lang={l}>{LOCALE_NAMES[l]}</option>
        ))}
      </select>
    </label>
  )
}

/** The brand's logo (and its dark-theme logo), else its icon or the product mark, with the name. */
export function BrandLogo({ brand: b }: { brand: Brand }) {
  const logo = safeUrl(b.logoUrl)
  const logoDark = safeUrl(b.logoDarkUrl)
  const icon = safeUrl(b.iconUrl)
  if (logo) {
    return (
      <>
        <img src={logo} alt={b.name} className={cn('sf__logo', logoDark && 'sf__logo--light')} referrerPolicy="no-referrer" />
        {logoDark ? (
          <img src={logoDark} alt={b.name} className="sf__logo sf__logo--dark" referrerPolicy="no-referrer" />
        ) : null}
      </>
    )
  }
  return (
    <span className="inline-flex items-center gap-2.5">
      {icon ? (
        <img src={icon} alt="" className="sf__icon" referrerPolicy="no-referrer" />
      ) : (
        <LogoMark className="size-8" name={b.name} />
      )}
      <span className="text-base font-semibold leading-tight tracking-tight text-[var(--lx-fg)]">{b.name}</span>
    </span>
  )
}

/**
 * While a live frame is shown: the brand's icon in the tab, its stylesheets and font, and its light or dark choice.
 * The server already did all of it for the first page; this keeps it right when the app moves to another app's page,
 * and takes it off again when the frame goes (the account pages and the console keep their own look).
 */
function useBrandOnDocument(b: Brand | null) {
  const icon = b?.iconUrl ?? null
  const sheets = (b?.customCssUrls ?? []).join('\n')
  const font = b?.font === 'custom' ? b.customFontUrl : null
  const scheme = b?.colorScheme ?? 'auto'

  useEffect(() => {
    if (!icon) return
    const link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    if (!link) return
    const before = { href: link.getAttribute('href'), type: link.getAttribute('type') }
    if (before.href === icon) return
    link.removeAttribute('type')
    link.setAttribute('href', icon)
    return () => {
      if (before.href) link.setAttribute('href', before.href)
      if (before.type) link.setAttribute('type', before.type)
    }
  }, [icon])

  useEffect(() => {
    if (!b) return
    const wanted = sheets ? sheets.split('\n') : []
    for (const el of document.querySelectorAll<HTMLLinkElement>('link[data-brand-css]')) {
      if (!wanted.includes(el.getAttribute('href') ?? '')) el.remove()
    }
    for (const href of wanted) {
      if (document.querySelector(`link[data-brand-css][href="${CSS.escape(href)}"]`)) continue
      const el = document.createElement('link')
      el.rel = 'stylesheet'
      el.href = href
      el.referrerPolicy = 'no-referrer'
      el.setAttribute('data-brand-css', '')
      document.head.appendChild(el)
    }
    return () => {
      for (const el of document.querySelectorAll('link[data-brand-css]')) el.remove()
    }
  }, [b, sheets])

  useEffect(() => {
    if (font) ensureFontFace(font)
  }, [font])

  useEffect(() => {
    if (scheme === 'auto') return
    const root = document.documentElement
    const before = root.getAttribute('data-theme')
    root.setAttribute('data-theme', scheme)
    return () => {
      if (before) root.setAttribute('data-theme', before)
      else root.removeAttribute('data-theme')
    }
  }, [scheme])
}

/** Declare the brand's uploaded font once (the server does it for the deployment's font). */
export function ensureFontFace(url: string) {
  const id = `brand-font-${url.slice(-20).replace(/[^a-z0-9]/gi, '')}`
  if (document.getElementById(id)) return
  const style = document.createElement('style')
  style.id = id
  style.textContent = `@font-face{font-family:'Brand Font';src:url(${url}) format('${url.endsWith('.woff2') ? 'woff2' : 'woff'}');font-display:swap}`
  document.head.appendChild(style)
}
