/**
 * The console's Fraunces (docs/designs/night-design-system.md, "Faces and the type scale", the console's Fraunces): the
 * full variable file belongs to the signed-in shell's own chunk, so a hosted page never requests it, and once the shell
 * has loaded in a tab its `:root` override stays, so the hosted frame's own `--lx-font-display` has to win.
 */
import type { Page } from '@playwright/test'
import { expect, test } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

/** The font and script files a page requests, by path. */
function watch(page: Page) {
  const fonts: string[] = []
  const scripts: string[] = []
  page.on('request', (req) => {
    const { pathname } = new URL(req.url())
    if (/\.(woff2?|ttf|otf)$/i.test(pathname)) fonts.push(pathname)
    else if (/\.js$/i.test(pathname)) scripts.push(pathname)
  })
  return { fonts, scripts }
}

const rootDisplay = (page: Page) => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--lx-font-display'))
const familyOf = (page: Page, selector: string) => page.locator(selector).first().evaluate((el) => getComputedStyle(el).fontFamily)

test.describe('the console\'s Fraunces', () => {
  test('a hosted page never requests it, nor the shell that loads it', async ({ page, app }) => {
    const { fonts, scripts } = watch(page)
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await page.evaluate(() => document.fonts.ready)

    expect(fonts.filter((f) => /fraunces-full/i.test(f))).toEqual([])
    expect(scripts.filter((s) => /AppShell/.test(s))).toEqual([])
    expect(await rootDisplay(page)).not.toContain('Fraunces Lullaby Full')
    expect(await page.evaluate(() => [...document.fonts].some((f) => f.family.replace(/"/g, '') === 'Fraunces Lullaby Full'))).toBe(false)
    expect(await familyOf(page, '[data-lx-part="title"]')).toMatch(/^"?Fraunces Lullaby"?,/)
  })

  test('the frame\'s own display face wins after the shell has loaded in the same tab', async ({ page, account, browserName }) => {
    // The account session's cookie is always Secure, and WebKit on Linux (CI's webkit-phone) refuses a Secure cookie on
    // http://localhost, so this sign-in never reaches the account center there. Chromium runs it in CI.
    test.skip(browserName === 'webkit' && process.platform === 'linux', 'WebKit on Linux refuses the Secure session cookie on http://localhost')
    const a = await account()
    const { fonts } = watch(page)
    const hosted = new Hosted(page)
    // Signed out, the account center sends the person to sign in and back.
    await page.goto('/account/profile')
    await expect(hosted.identifier).toBeVisible()
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(page).toHaveURL(/\/account\/profile/)

    // The shell has loaded: its override is on `:root`, and the console's titles use the full face.
    const title = page.getByRole('heading', { level: 1 })
    await expect(title).toBeVisible()
    // The shell's stylesheet is its own lazily loaded chunk, so it can land after the title is painted: wait for it.
    await expect.poll(() => rootDisplay(page)).toContain('Fraunces Lullaby Full')
    await expect.poll(() => title.evaluate((el) => getComputedStyle(el).fontFamily)).toMatch(/^"?Fraunces Lullaby Full"?,/)
    await page.evaluate(() => document.fonts.ready)
    await expect.poll(() => fonts.some((f) => /fraunces-full\.[0-9a-f]{8}\.woff2$/.test(f))).toBe(true)

    // Without a reload, to a hosted page (a client-side route change keeps the shell's CSS in the tab).
    await page.evaluate(() => {
      window.history.pushState({}, '', '/signed-out')
      window.dispatchEvent(new PopStateEvent('popstate'))
    })
    const frameTitle = page.locator('[data-lx-part="title"]').first()
    await expect(frameTitle).toBeVisible()
    expect(await rootDisplay(page)).toContain('Fraunces Lullaby Full')
    const family = await frameTitle.evaluate((el) => getComputedStyle(el).fontFamily)
    expect(family).toMatch(/^"?Fraunces Lullaby"?,/)
    expect(family).not.toContain('Full')
    expect(await page.locator('.sf').first().evaluate((el) => getComputedStyle(el).getPropertyValue('--lx-font-display'))).not.toContain('Full')
  })
})
