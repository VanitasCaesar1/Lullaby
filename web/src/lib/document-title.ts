import { useEffect } from 'react'

/**
 * The tab title: `<page> · <name>`, as the server writes it into index.html before any script runs
 * (`crates/api/src/brand_page.rs`), kept current as the app moves between pages. The console adds `[DEV] ` on a
 * development deployment (`EnvironmentBadge`).
 */
let prefix = ''
let label: string | null = null
let name = ''

function write() {
  if (!name) return
  document.title = `${prefix}${label ? `${label} · ` : ''}${name}`
}

/** `Label · Name`, or the name alone. */
export function composeTitle(pageLabel: string | null, brandName: string): string {
  return pageLabel ? `${pageLabel} · ${brandName}` : brandName
}

/** The marker before every title (`[DEV] `), or none. */
export function setTitlePrefix(next: string) {
  prefix = next
  write()
}

/** Name the page in the tab while it is shown. */
export function usePageTitle(pageLabel: string | null, brandName: string) {
  useEffect(() => {
    label = pageLabel
    name = brandName
    write()
  }, [pageLabel, brandName])
}

/** The words before the brand's name, by path (the server's `page_label`). */
export function pageLabelOf(path: string): string | null {
  const under = (p: string) => path === p || path.startsWith(`${p}/`)
  if (['/login', '/universal-login', '/register'].includes(path)) return 'Sign in'
  if (path === '/signed-in') return 'Signed in'
  if (path === '/signed-out') return 'Signed out'
  if (path === '/device') return 'Sign in to a device'
  if (path === '/authorize/consent') return 'Allow access'
  if (path === '/reset-password' || under('/password/reset')) return 'Reset your password'
  if (path === '/verify-email' || under('/email/verify')) return 'Verify your email'
  if (path === '/email-change') return 'Confirm your email'
  if (under('/recover')) return 'Recover your account'
  if (under('/magic')) return 'Signing in'
  if (under('/sign-in/sso') || under('/sign-in/sso-confirm')) return 'Single sign-on'
  if (under('/invite')) return 'Invitation'
  if (under('/org-setup')) return 'Set up single sign-on'
  if (under('/dashboard')) return 'Admin console'
  if (under('/account')) return 'Your account'
  return null
}
