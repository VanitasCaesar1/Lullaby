/**
 * What the person agrees to before an app gets a code: the app's consent screen (an app that is not first-party) and
 * the terms an app asks for (`sign_up.require_terms`, §1.2). The server enforces both; the page only asks.
 */
import { TERMS_CLIENT_ID, THIRD_PARTY_CLIENT_ID } from '../env'
import { expect, test } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

test.describe('consent', () => {
  test('a third-party app asks for consent, and Allow returns the person to it', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request({}, THIRD_PARTY_CLIENT_ID)
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(page).toHaveURL(/\/authorize\/consent/)
    await expect(page.getByText('This app will be able to:')).toBeVisible()
    await hosted.axe('consent')
    await hosted.button('Allow').click()
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect((await app.exchange(req, back.code!, THIRD_PARTY_CLIENT_ID)).access_token).toBeTruthy()
  })

  test('a refresh of the consent page loses the app\'s held token and signs in again with the same request', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request({}, THIRD_PARTY_CLIENT_ID)
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(page).toHaveURL(/\/authorize\/consent/)
    await hosted.expectAt('consent', 'consent/ask')
    await page.reload()
    // The token is in memory only, and there is no cookie session: the person signs in, and comes back to this request.
    await expect(page).toHaveURL(/\/universal-login\?.*return_to=/)
    expect(decodeURIComponent(page.url())).toContain(`state=${req.state}`)
  })

  test('Deny returns the person to the app with access_denied', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request({}, THIRD_PARTY_CLIENT_ID)
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await hosted.button('Deny').click()
    const back = await app.returned(page, req)
    expect(back.error).toBe('access_denied')
    expect(back.code).toBeNull()
  })

  test('an app that asks for the terms shows them after sign-in, and the checkbox is required', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request({}, TERMS_CLIENT_ID)
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(hosted.heading('Before you continue')).toBeVisible()
    await hosted.axe('consent/terms')
    await hosted.button('Continue').click()
    await expect(hosted.alert).toContainText('Tick the box to continue')
    await page.getByRole('checkbox').click()
    await hosted.button('Continue').click()
    expect((await app.returned(page, req)).code).toBeTruthy()
  })

  test('terms that were accepted are not asked again', async ({ page, app, account }) => {
    const a = await account()
    const first = new Hosted(page)
    const req = app.request({}, TERMS_CLIENT_ID)
    await first.open(req.url)
    await first.identify(a.email)
    await first.signInWithPassword(a.password)
    await page.getByRole('checkbox').click()
    await first.button('Continue').click()
    await app.returned(page, req)

    const again = new Hosted(await page.context().newPage())
    const req2 = app.request({}, TERMS_CLIENT_ID)
    await again.open(req2.url)
    await again.identify(a.email)
    await again.signInWithPassword(a.password)
    expect((await app.returned(again.page, req2)).code).toBeTruthy()
  })
})
