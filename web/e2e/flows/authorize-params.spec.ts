/**
 * One test per row of the authorize-parameter table (flows-and-contracts.md §2): `supported` parameters do what the
 * table says, `ignored` ones change nothing, `refused` ones come back to the app's redirect URI as the documented
 * error. CUJ 1 is the first test group.
 */
import { MAIN_ORIGIN } from '../env'
import { expect, test } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

test.describe('authorize parameters', () => {
  test.describe('login_hint (supported)', () => {
    test('CUJ 1: pre-fills identify and is removed from the address bar on load', async ({ page, app, identity }) => {
      const hosted = new Hosted(page)
      await page.goto(app.request({ login_hint: identity }).url)
      await expect(hosted.identifier).toHaveValue(identity)
      await expect(page).not.toHaveURL(/login_hint/)
      expect(page.url()).toContain('client_id=')
    })

    test('is in no copy of the request the page parks in browser storage', async ({ page, app, identity }) => {
      const hosted = new Hosted(page)
      await page.goto(app.request({ login_hint: identity }).url)
      await expect(hosted.identifier).toHaveValue(identity)
      await hosted.identify(identity)
      await expect(hosted.heading('Create your account')).toBeVisible()
      const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }))
      expect(stored).not.toContain(encodeURIComponent(identity))
      expect(stored).not.toContain(identity)
    })

    test('a hint longer than 320 characters is ignored', async ({ page, app }) => {
      const hosted = new Hosted(page)
      await page.goto(app.request({ login_hint: `${'a'.repeat(330)}@example.test` }).url)
      await expect(hosted.identifier).toBeVisible()
      await expect(hosted.identifier).toHaveValue('')
    })

    test('the sign-in page and the magic-link page are served with Referrer-Policy: no-referrer', async ({ page, app }) => {
      const hosted = new Hosted(page)
      const res = await page.goto(app.request({ login_hint: 'someone@example.test' }).url)
      await hosted.identifier.waitFor()
      expect(res?.headers()['referrer-policy']).toBe('no-referrer')
      const magic = await page.request.get(`${MAIN_ORIGIN}/magic/not-a-real-token`)
      expect(magic.headers()['referrer-policy']).toBe('no-referrer')
    })
  })

  test.describe('screen_hint (supported)', () => {
    test('sign-up opens the sign-up form, and a new address leads into it', async ({ page, app, identity }) => {
      const hosted = new Hosted(page)
      await page.goto(app.request({ login_hint: identity, screen_hint: 'sign-up' }).url)
      await expect(hosted.heading('Create your account')).toBeVisible()
      await expect(hosted.identifier).toHaveValue(identity)
      await expect(page.getByText('No account yet?')).toHaveCount(0)
      await hosted.button('Continue').click()
      await expect(hosted.passwordField.or(page.getByLabel('New password', { exact: true }))).toBeVisible()
    })

    // The identify step carries `sign-in` whatever the hint (§1.4): the hint changes its words, and the page becomes
    // `sign-up` when the new address leads into the sign-up flow.
    test('CUJ 1: the page opens as the identify step with the sign-up words, and becomes sign-up with a new address', async ({ page, app, identity }) => {
      const hosted = new Hosted(page)
      await page.goto(app.request({ login_hint: identity, screen_hint: 'sign-up' }).url)
      await expect(hosted.heading('Create your account')).toBeVisible()
      await hosted.expectAt('sign-in', 'identify/identifier')
      await expect(hosted.identifier).toHaveValue(identity)
      await hosted.button('Continue').click()
      await expect(hosted.heading('Create your account')).toBeVisible()
      await hosted.expectAt('sign-up', 'sign-up/password')
    })

    for (const hint of ['sign-in', 'signup', 'anything-else']) {
      test(`${hint} shows sign-in (any value but sign-up is ignored)`, async ({ page, app }) => {
        const hosted = new Hosted(page)
        await page.goto(app.request({ screen_hint: hint }).url)
        await expect(hosted.heading('Sign in')).toBeVisible()
      })
    }
  })

  test.describe('prompt', () => {
    test('prompt=none is refused with interaction_required, to the app', async ({ page, app }) => {
      const req = app.request({ prompt: 'none' })
      await page.goto(req.url)
      const back = await app.returned(page, req)
      expect(back.error).toBe('interaction_required')
      expect(back.code).toBeNull()
    })

    test('prompt=select_account is refused with account_selection_required, to the app', async ({ page, app }) => {
      const req = app.request({ prompt: 'select_account' })
      await page.goto(req.url)
      const back = await app.returned(page, req)
      expect(back.error).toBe('account_selection_required')
    })

    test('prompt=login shows the sign-in page', async ({ page, app }) => {
      const hosted = new Hosted(page)
      await page.goto(app.request({ prompt: 'login' }).url)
      await expect(hosted.identifier).toBeVisible()
    })
  })

  test('a signed request object (request) is refused with request_not_supported, to the app', async ({ page, app }) => {
    const req = app.request({ request: 'eyJhbGciOiJub25lIn0.e30.' })
    await page.goto(req.url)
    const back = await app.returned(page, req)
    expect(back.error).toBe('request_not_supported')
  })

  test('ignored parameters change nothing, and the sign-in still finishes', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request({
      domain_hint: 'example.test', max_age: '0', id_token_hint: 'not-a-token', acr_values: 'urn:example:mfa',
      claims: '{"id_token":{"email":null}}', an_unknown_parameter: 'x',
    })
    await hosted.open(req.url)
    await expect(hosted.heading('Sign in')).toBeVisible()
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect(back.code).toBeTruthy()
  })

  test('ui_locales picks the page language, and the default is English', async ({ page, app }) => {
    const hosted = new Hosted(page)
    await page.goto(app.request({ ui_locales: 'hi' }).url)
    await expect(page.locator('html')).toHaveAttribute('lang', /^hi/)
    await expect(hosted.heading('Sign in')).toHaveCount(0)
    await page.goto(app.request().url)
    await expect(hosted.heading('Sign in')).toBeVisible()
  })

  test('organization is accepted and the page still opens', async ({ page, app, state }) => {
    const hosted = new Hosted(page)
    await page.goto(app.request({ organization: state.sso.slug }).url)
    await expect(hosted.identifier).toBeVisible()
  })
})
