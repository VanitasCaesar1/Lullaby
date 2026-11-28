/**
 * Magic links (§1.2, CUJ 5). The app's request is parked in the browser that asked for the link, so the link
 * finishes the sign-in there; opened elsewhere it signs the person in there and tells them to go back.
 */
import { TERMS_CLIENT_ID } from '../env'
import { expect, test, waitsFor } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

/** Asks for a link from the sign-in of `req` and returns where it points. */
async function requestLink(hosted: Hosted, email: string, mailbox: import('../capture').Mailbox, url: string): Promise<string> {
  const since = Date.now() - 500
  await hosted.open(url)
  await hosted.identify(email)
  await hosted.button('Use a code instead').click()
  await hosted.button('Email me a sign-in link').click()
  await expect(hosted.page.getByText('Check your email for a sign-in link.')).toBeVisible()
  return mailbox.link(email, '/magic/', since)
}

test.describe('magic link', () => {
  test('the link finishes the sign-in in the browser that asked for it', async ({ page, app, account, mailbox }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request()
    const link = await requestLink(hosted, a.email, mailbox, req.url)
    await hosted.axe('magic-link/sent')
    await page.goto(link)
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect((await app.exchange(req, back.code!)).access_token).toBeTruthy()
  })

  test('a link works once', async ({ page, app, account, mailbox }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request()
    const link = await requestLink(hosted, a.email, mailbox, req.url)
    await page.goto(link)
    await app.returned(page, req)
    await page.goto(link)
    await expect(page.getByRole('alert')).toContainText(/couldn't sign you in/i)
  })

  test('an app that asks for the terms gets the terms step after the link', async ({ page, app, account, mailbox }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request({}, TERMS_CLIENT_ID)
    const link = await requestLink(hosted, a.email, mailbox, req.url)
    await page.goto(link)
    await expect(hosted.heading('Before you continue')).toBeVisible()
    await hosted.axe('magic-link/terms')
    await hosted.button('Continue').click()
    await expect(hosted.alert).toContainText('Tick the box to continue')
    await page.getByRole('checkbox').click()
    await hosted.button('Continue').click()
    expect((await app.returned(page, req)).code).toBeTruthy()
  })

  // CUJ 5, first outcome. Today the page refuses with "This account uses an authenticator app. Go back and sign in
  // with a code or your password" instead of asking for the code.
  test('CUJ 5: an account with an authenticator is asked for the code, then returned to the app', async ({ page, app, account, mailbox }) => {
    waitsFor('37', 'MagicLink continues into the mfa flow on requires_mfa (it refuses today)')
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    const req = app.request()
    const link = await requestLink(hosted, a.email, mailbox, req.url)
    await page.goto(link)
    await expect(hosted.heading('2-step verification')).toBeVisible()
    await hosted.enterCode(await a.authenticator!.code())
    expect((await app.returned(page, req)).code).toBeTruthy()
  })

  // CUJ 5, second outcome: another browser has no parked request.
  test('CUJ 5: a link opened in another browser says to go back to the device where the sign-in started', async ({ page, browser, app, account, mailbox, ip }) => {
    waitsFor('37', 'MagicLink shows the "go back to the device where you started" notice when no request is parked')
    const a = await account()
    const hosted = new Hosted(page)
    const link = await requestLink(hosted, a.email, mailbox, app.request().url)
    const other = await browser.newContext({ extraHTTPHeaders: { 'x-real-ip': ip } })
    const elsewhere = await other.newPage()
    await elsewhere.goto(link)
    await expect(elsewhere.getByText(/Go back to the device where you started to finish signing in/)).toBeVisible()
    await other.close()
  })
})
