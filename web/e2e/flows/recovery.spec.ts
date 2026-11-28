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

  test('the reset link\'s page keeps the form across a refresh, because its token is in the address', async ({ page, account, mailbox }) => {
    const a = await account()
    const since = Date.now() - 500
    await page.goto('/password/reset')
    await page.getByLabel('Email address').fill(a.email)
    await page.getByRole('button', { name: 'Send link' }).click()
    await page.goto(await mailbox.link(a.email, '/password/reset/', since))
    const hosted = new Hosted(page)
    await hosted.expectAt('recovery', 'recovery/email-password')
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Choose a new password' })).toBeVisible()
    await hosted.expectAt('recovery', 'recovery/email-password')
  })

  test('the ladder offers its ways, and the choice passes the accessibility check', async ({ page, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await page.goto('/recover')
    await hosted.expectAt('recovery', 'recovery/identify')
    await page.getByLabel('Phone number or email').fill(a.email)
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(hosted.heading("How can we check it's you?")).toBeVisible()
    await expect(page.getByRole('button', { name: /Text a code to my phone/ })).toBeVisible()
    await expect(page.getByRole('button', { name: /Email a code to me/ })).toBeVisible()
    await expect(page.getByRole('button', { name: /Use a backup code/ })).toBeVisible()
    await hosted.axe('recovery/choose')
  })

  test('a refresh in the middle of a recovery starts again with a notice, and nothing typed is in the history', async ({ page, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await page.goto('/recover')
    await page.getByLabel('Phone number or email').fill(a.email)
    await page.getByRole('button', { name: 'Continue' }).click()
    await expect(hosted.heading("How can we check it's you?")).toBeVisible()
    await hosted.expectAt('recovery', 'recovery/choose')
    // The history entry holds the flow and the step, and nothing else: no address, no attempt.
    const state = await page.evaluate(() => JSON.stringify(history.state))
    expect(state).toContain('recovery/choose')
    expect(state).not.toContain(a.email)

    await page.reload()
    await expect(hosted.heading('Get back into your account')).toBeVisible()
    await expect(page.getByText('That took too long. Start again.')).toBeVisible()
    await hosted.expectAt('recovery', 'recovery/identify')
  })

  test('a refused code stays on the code step', async ({ page, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await page.goto('/recover')
    await page.getByLabel('Phone number or email').fill(a.email)
    await page.getByRole('button', { name: 'Continue' }).click()
    await page.getByRole('button', { name: /Email a code to me/ }).click()
    await hosted.enterCode('000000')
    await hosted.button('Continue').click()
    await expect(hosted.alert).toBeVisible()
    await hosted.expectAt('recovery', 'recovery/code')
  })

  test('Other ways goes from the code back to the choice, with the attempt kept', async ({ page, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await page.goto('/recover')
    await page.getByLabel('Phone number or email').fill(a.email)
    await page.getByRole('button', { name: 'Continue' }).click()
    await page.getByRole('button', { name: /Email a code to me/ }).click()
    await expect(hosted.heading('Enter the code')).toBeVisible()
    await page.getByRole('button', { name: 'Other ways' }).click()
    await expect(hosted.heading("How can we check it's you?")).toBeVisible()
    await hosted.expectAt('recovery', 'recovery/choose')
    await expect(page.getByRole('button', { name: /Use a backup code/ })).toBeVisible()
  })
})
