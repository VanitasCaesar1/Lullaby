/**
 * One test per distinct edge-case behaviour (flows-and-contracts.md §1.5) that the specs of the flows do not already
 * show: the network, the rate limit, a second tab, and going Back after the server accepted a step. Wrong codes and
 * the account lock are in `sign-in.spec.ts`; refresh and the expired challenge are there and in `mfa.spec.ts`.
 */
import { expect, test, waitsFor } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

test.describe('edge cases', () => {
  test('a network failure is said, and a retry finishes the sign-in', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await expect(hosted.passwordField).toBeVisible()
    await page.route('**/login', (route) => route.abort('connectionfailed'))
    await hosted.signInWithPassword(a.password)
    await expect(hosted.alert).toBeVisible()
    await page.unroute('**/login')
    await hosted.signInWithPassword(a.password)
    await expect(page).toHaveURL(/127\.0\.0\.1:3109/)
  })

  // §1.5: a network failure keeps the input. The password step clears the field today.
  test('a network failure keeps what was typed', async ({ page, app, account }) => {
    waitsFor('37', 'the flow default for a network failure keeps the input (the password step clears it today)')
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await page.route('**/login', (route) => route.abort('connectionfailed'))
    await hosted.signInWithPassword(a.password)
    await expect(hosted.alert).toBeVisible()
    await expect(hosted.passwordField).toHaveValue(a.password)
  })

  test('a rate limit shows a countdown from retry_after and holds the submit until it ends', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await page.route('**/login', (route) => route.fulfill({
      status: 429,
      headers: { 'retry-after': '4' },
      contentType: 'application/json',
      body: JSON.stringify({ error: 'rate_limited', message: 'Too many requests. Try again later.', retry_after: 4 }),
    }))
    await hosted.signInWithPassword(a.password)
    await expect(hosted.alert).toContainText(/\d+\s*s/)
    await expect(hosted.button('Sign in')).toBeDisabled()
    await page.unroute('**/login')
    await expect(hosted.button('Sign in')).toBeEnabled({ timeout: 8_000 })
    await hosted.signInWithPassword(a.password)
    await expect(page).toHaveURL(/127\.0\.0\.1:3109/)
  })

  test('a second tab is independent of the first', async ({ page, context, app, account }) => {
    const a = await account()
    const first = new Hosted(page)
    await first.open(app.request().url)
    await first.identify(a.email)
    await expect(first.passwordField).toBeVisible()

    const second = new Hosted(await context.newPage())
    const req = app.request()
    await second.open(req.url)
    await second.identify(a.email)
    await second.signInWithPassword(a.password)
    await app.returned(second.page, req)

    // The first tab is still where it was, and can finish its own sign-in.
    await expect(first.passwordField).toBeVisible()
    await first.signInWithPassword(a.password)
    await expect(page).toHaveURL(/127\.0\.0\.1:3109/)
  })

  test('Back from the code step returns to identify', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.button('Use a code instead').click()
    await expect(hosted.codeField).toBeVisible()
    await hosted.button('Go back').click()
    await expect(hosted.identifier).toBeVisible()
  })

  // §1.5: after the server accepted the password, Back from the challenge goes to the earlier step's lost-state
  // target (identify, with the notice), not to a password step whose answer the server already took.
  test('Back from the authenticator step goes to identify with the notice', async ({ page, app, account }) => {
    waitsFor('37', 'the mfa step\'s Back goes to the earlier step\'s lost-state target (the page goes back to the password step today)')
    const a = await account({ totp: true })
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(hosted.heading('2-step verification')).toBeVisible()
    await hosted.button('Go back').click()
    await expect(hosted.identifier).toBeVisible()
    await expect(page.getByText('That took too long. Sign in again.')).toBeVisible()
  })

  test('focus moves to the new step\'s heading on every step change', async ({ page, app, account }) => {
    waitsFor('34', 'useFlow moves focus to the step heading')
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await expect(hosted.heading(/Welcome back/)).toBeFocused()
  })
})
