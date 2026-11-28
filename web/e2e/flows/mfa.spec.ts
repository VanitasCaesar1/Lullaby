/**
 * The second factor (§1.2, "before the token"): an authenticator code or a backup code after the first factor, a
 * challenge that expires, and a challenge a wrong answer does not burn. Passkeys need Chromium's virtual
 * authenticator and are not covered here (see the harness notes in docs/src/contributing/development.md).
 */
import { MFA_CHALLENGE_TTL_SECS } from '../env'
import { expect, test, waitsFor } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

test.describe('mfa', () => {
  test('an authenticator code finishes a password sign-in', async ({ page, app, account }) => {
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(hosted.heading('2-step verification')).toBeVisible()
    await hosted.axe('mfa/totp')
    await hosted.enterCode(await a.authenticator!.code())
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect(back.code).toBeTruthy()
  })

  test('an authenticator code also finishes an email-code sign-in', async ({ page, app, account }) => {
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.button('Use a code instead').click()
    await hosted.enterCode('424242')
    await expect(hosted.heading('2-step verification')).toBeVisible()
    await hosted.enterCode(await a.authenticator!.code())
    expect((await app.returned(page, req)).code).toBeTruthy()
  })

  test('a wrong authenticator code stays on the step, and the right one still works', async ({ page, app, account }) => {
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await hosted.enterCode(a.authenticator!.wrongCode())
    await expect(hosted.alert).toBeVisible()
    await expect(hosted.heading('2-step verification')).toBeVisible()
    await hosted.codeField.fill('')
    await hosted.enterCode(await a.authenticator!.code())
    expect((await app.returned(page, req)).code).toBeTruthy()
  })

  test('a backup code finishes the sign-in once', async ({ page, app, account }) => {
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await hosted.button('Use backup code').click()
    await expect(hosted.heading('Use a backup code')).toBeVisible()
    await hosted.axe('mfa/backup')
    await page.getByLabel('Backup code').fill(a.backupCodes![0])
    await hosted.button('Verify').click()
    expect((await app.returned(page, req)).code).toBeTruthy()

    // The same code is spent: a second sign-in with it is refused.
    const again = new Hosted(await page.context().newPage())
    await again.open(app.request().url)
    await again.identify(a.email)
    await again.signInWithPassword(a.password)
    await again.button('Use backup code').click()
    await again.page.getByLabel('Backup code').fill(a.backupCodes![0])
    await again.button('Verify').click()
    await expect(again.alert).toBeVisible()
  })

  async function expireChallenge({ page, app, account }: Pick<import('../fixtures').Fixtures, 'app' | 'account'> & { page: import('@playwright/test').Page }) {
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(hosted.heading('2-step verification')).toBeVisible()
    await page.waitForTimeout((MFA_CHALLENGE_TTL_SECS + 1) * 1000)
    await hosted.enterCode(await a.authenticator!.code())
    return hosted
  }

  test('a challenge that outlives mfa_challenge_ttl_secs sends the person back to the start', async ({ page, app, account }) => {
    const hosted = await expireChallenge({ page, app, account })
    await expect(hosted.identifier).toBeVisible()
    await expect(page.getByLabel('6-digit verification code')).toHaveCount(0)
  })

  test('the expired challenge says so with the existing notice', async ({ page, app, account }) => {
    waitsFor('37', 'lost-state target: identify with "That took too long. Sign in again." (the page returns silently today)')
    const hosted = await expireChallenge({ page, app, account })
    await expect(hosted.identifier).toBeVisible()
    await expect(page.getByText('That took too long. Sign in again.')).toBeVisible()
  })
})
