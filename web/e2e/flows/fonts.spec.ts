/**
 * The hosted pages' faces (docs/designs/night-design-system.md, "Faces and the type scale"): an unbranded page preloads
 * Instrument Sans and the Fraunces cut and draws its heading in `Fraunces Lullaby`; a page whose brand has a font of
 * its own downloads neither (the stub provider's deployment sets `font = "serif"`, see global-setup.ts); and the device
 * page never loads the console's monospace face.
 */
import { createHash, randomBytes } from 'node:crypto'
import type { Page } from '@playwright/test'
import { CLIENT_ID, IDP_CLIENT_ID, IDP_ORIGIN, MAIN_ORIGIN, SSO_ORG_SLUG } from '../env'
import { expect, test } from '../fixtures'
import { call } from '../fixtures/api'
import { Hosted } from '../fixtures/hosted'

interface DeviceCode { user_code: string }

/** The font files a page requests, by file name. */
function watchFonts(page: Page): string[] {
  const seen: string[] = []
  page.on('request', (req) => {
    const url = new URL(req.url())
    if (/\.(woff2?|ttf|otf)$/i.test(url.pathname)) seen.push(url.pathname)
  })
  return seen
}

const preloaded = (page: Page) =>
  page.locator('link[rel="preload"][as="font"]').evaluateAll((links) => links.map((l) => (l as HTMLLinkElement).getAttribute('href')))

test.describe('hosted fonts', () => {
  test('an unbranded sign-in page preloads both faces and draws its heading in Fraunces Lullaby', async ({ page, app }) => {
    const fonts = watchFonts(page)
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)

    const hrefs = await preloaded(page)
    expect(hrefs.sort()).toEqual([
      expect.stringMatching(/^\/fonts\/fraunces-lullaby\.[0-9a-f]{8}\.woff2$/),
      expect.stringMatching(/^\/fonts\/instrument-sans-latin\.[0-9a-f]{8}\.woff2$/),
    ])
    await expect(page.locator('link[rel="preload"][as="font"]')).toHaveCount(2)
    for (const link of await page.locator('link[rel="preload"][as="font"]').all()) {
      await expect(link).toHaveAttribute('type', 'font/woff2')
      await expect(link).toHaveAttribute('crossorigin', '')
    }

    const heading = page.locator('[data-lx-part="title"]').first()
    await expect(heading).toBeVisible()
    expect(await heading.evaluate((el) => getComputedStyle(el).fontFamily)).toMatch(/^"?Fraunces Lullaby"?,/)
    // The face is on the page, loaded from the committed file, and what the heading is set in.
    await page.evaluate(() => document.fonts.ready)
    expect(await page.evaluate(() => document.fonts.check('500 26px "Fraunces Lullaby"', 'Sign in'))).toBe(true)
    expect(await page.evaluate(() => [...document.fonts].some((f) => f.family.replace(/"/g, '') === 'Fraunces Lullaby' && f.status === 'loaded'))).toBe(true)

    // Both faces were fetched from the committed files (WebKit may ask for the Fraunces cut twice).
    expect(fonts.filter((f) => f.includes('fraunces-lullaby')).length).toBeGreaterThanOrEqual(1)
    expect(fonts.filter((f) => f.includes('instrument-sans-latin.')).length).toBeGreaterThanOrEqual(1)
    expect(fonts.filter((f) => /jetbrains|fraunces-full/i.test(f))).toEqual([])
  })

  test('a page whose brand has its own font preloads neither face and never fetches the title face', async ({ page }) => {
    // The stub provider's deployment is set to a font of its own, so its hosted page is the branded case.
    const verifier = randomBytes(32).toString('base64url')
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: IDP_CLIENT_ID,
      redirect_uri: `${MAIN_ORIGIN}/sso/oidc/${SSO_ORG_SLUG}/callback`,
      scope: 'openid',
      state: 'fonts',
      nonce: 'fonts',
      code_challenge: createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256',
    })
    const fonts = watchFonts(page)
    const hosted = new Hosted(page)
    await hosted.open(`${IDP_ORIGIN}/authorize?${params}`)
    await page.evaluate(() => document.fonts.ready)

    expect(await preloaded(page)).toEqual([])
    const stack = await page.locator('[data-lx-part="title"]').first().evaluate((el) => getComputedStyle(el).fontFamily)
    expect(stack).not.toContain('Fraunces')
    expect(stack).not.toContain('Instrument')
    // The title face is never fetched. The text face is not asserted: WebKit fetches the Latin file for the page's own
    // (empty) body, whose `:root` stack names Instrument Sans, even when nothing on the page is drawn in it; what the
    // brand's font prevents is the preload, and that nothing in the frame is set in it (the stack above).
    expect(fonts.filter((f) => /fraunces/i.test(f))).toEqual([])
  })

  test('/device loads no JetBrains Mono', async ({ page, account, ip, browserName }) => {
    // /device needs the account session, whose cookie is always Secure; WebKit on Linux (CI's webkit-phone) refuses a
    // Secure cookie on http://localhost, so the sign-in never reaches the code step there. Chromium runs it in CI.
    test.skip(browserName === 'webkit' && process.platform === 'linux', 'WebKit on Linux refuses the Secure session cookie on http://localhost')
    const a = await account()
    const device = await call<DeviceCode>('/device/code', { client_id: CLIENT_ID }, { ip, form: true })
    const fonts = watchFonts(page)
    const hosted = new Hosted(page)
    await page.goto(`/device?code=${device.user_code}`)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    // The page that shows the code in a monospace field, the one place the hosted pages ask for it.
    await expect(page.getByLabel('Device code')).toBeVisible()
    await page.evaluate(() => document.fonts.ready)

    const mono = await page.getByLabel('Device code').evaluate((el) => getComputedStyle(el).fontFamily)
    expect(mono).not.toMatch(/jetbrains/i)
    expect(mono).toMatch(/ui-monospace|monospace/)
    expect(fonts.filter((f) => /jetbrains/i.test(f))).toEqual([])
    expect(await page.evaluate(() => [...document.fonts].filter((f) => /jetbrains/i.test(f.family) && f.status !== 'unloaded').length)).toBe(0)
  })
})
