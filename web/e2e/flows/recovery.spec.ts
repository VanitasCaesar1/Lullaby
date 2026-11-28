/**
 * Recovery: a forgotten password (`/password/reset`, a link by email) and a lost authenticator (`/recover`). The
 * messages arrive at the capture server, which is where a person's inbox is in these tests.
 */
import { expect, PASSWORD, test } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

test.describe('recovery', () => {
  test('a forgotten password is replaced through the emailed link', async ({ page, app, account, mailbox }) => {
    const a = await account()
    const since = Date.now() - 500
    await page.goto('/password/reset')
    await page.getByLabel('Email address').fill(a.email)
    await page.getByRole('button', { name: 'Send link' }).click()
    await expect(page.getByRole('heading', { name: 'Check your email' })).toBeVisible()
    const link = await mailbox.link(a.email, '/password/reset/', since)
    await page.goto(link)
    await expect(page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible()
    const fresh = 'Fresh-Password-2!'
    await page.getByLabel('New password', { exact: true }).fill(fresh)
    await page.getByLabel('Confirm password').fill(fresh)
    await page.getByRole('button', { name: 'Reset password' }).click()
    await expect(page.getByRole('heading', { name: 'Password changed' })).toBeVisible()

    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(fresh)
    expect((await app.returned(page, req)).code).toBeTruthy()
  })

  test('the old password stops working after a reset', async ({ page, app, account, mailbox }) => {
    const a = await account()
    const since = Date.now() - 500
    await page.goto('/password/reset')
    await page.getByLabel('Email address').fill(a.email)
    await page.getByRole('button', { name: 'Send link' }).click()
    await page.goto(await mailbox.link(a.email, '/password/reset/', since))
    await page.getByLabel('New password', { exact: true }).fill('Another-Password-3!')
    await page.getByLabel('Confirm password').fill('Another-Password-3!')
    await page.getByRole('button', { name: 'Reset password' }).click()
    await expect(page.getByRole('heading', { name: 'Password changed' })).toBeVisible()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password || PASSWORD)
    await expect(hosted.alert).toBeVisible()
  })

  test('a reset link that is not valid is refused', async ({ page }) => {
    await page.goto('/password/reset/not-a-real-token')
    await page.getByLabel('New password', { exact: true }).fill('Another-Password-3!')
    await page.getByLabel('Confirm password').fill('Another-Password-3!')
    await page.getByRole('button', { name: 'Reset password' }).click()
    await expect(page.getByRole('alert')).toBeVisible()
  })

  test('the recovery page opens from the authenticator step', async ({ page, app, account }) => {
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await page.getByRole('link', { name: 'Recover your account' }).click()
    await expect(page).toHaveURL(/\/recover/)
    await hosted.axe('recovery/start')
  })
})
