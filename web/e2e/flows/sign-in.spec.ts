/**
 * Sign-in (flows-and-contracts.md §1, CUJ 2): the happy paths of the first factors, and one test per distinct
 * behaviour of a wrong answer. Every test signs in through the real `/authorize` request and ends at the app.
 */
import { MAX_LOGIN_ATTEMPTS, TEST_CODE } from '../env'
import { expect, test, waitsFor } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

test.describe('sign-in', () => {
  test('a password sign-in returns the person to the app', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.axe('identify')
    await hosted.identify(a.email)
    await expect(hosted.heading(/Welcome back/)).toBeVisible()
    await hosted.axe('sign-in/password')
    await hosted.signInWithPassword(a.password)
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect((await app.exchange(req, back.code!)).access_token).toBeTruthy()
  })

  test('an email code signs the person in', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.identify(a.email)
    await hosted.button('Use a code instead').click()
    await expect(hosted.heading(/Welcome back|Verify your email/)).toBeVisible()
    await hosted.axe('sign-in/email-code')
    await hosted.enterCode(TEST_CODE)
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect(back.code).toBeTruthy()
  })

  test('a wrong code stays on the step and says so', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.button('Use a code instead').click()
    await hosted.enterCode('000000')
    await expect(hosted.alert).toBeVisible()
    await expect(hosted.codeField).toBeVisible()
    expect(page.url()).toContain('/universal-login')
  })

  // §1.5: a wrong code keeps the input focused.
  test('a wrong code keeps the code field focused', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.button('Use a code instead').click()
    await hosted.enterCode('000000')
    await expect(hosted.alert).toBeVisible()
    await expect(hosted.codeField).toBeFocused()
  })

  test('a wrong password stays on the step and says so', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.signInWithPassword('Not-The-Password-1')
    await expect(hosted.alert).toBeVisible()
    await expect(hosted.passwordField).toBeVisible()
  })

  // The account lock is progressive and starts at 60 seconds (`AccountLockout`, not `lockout_duration_secs`), so the
  // test checks the page while it counts down and does not wait it out.
  test('repeated wrong passwords lock the account: the page counts down and holds the submit', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    for (let i = 0; i < MAX_LOGIN_ATTEMPTS; i += 1) {
      await hosted.signInWithPassword(`Wrong-Password-${i}A`)
      await expect(hosted.alert).toBeVisible()
    }
    await hosted.signInWithPassword('Wrong-Password-Z9')
    await expect(hosted.alert).toContainText(/locked.*\d+\s*s/i)
    await expect(hosted.button('Sign in')).toBeDisabled()
    // The right password is refused while the lock lasts.
    await hosted.passwordField.fill(a.password)
    await expect(hosted.button('Sign in')).toBeDisabled()
  })

  test('CUJ 2: refreshing on the email-code step returns to identify, and Back leaves the sign-in', async ({ page, app, account }) => {
    waitsFor('37', 'the flow\'s lost-state target: identify, with "That took too long. Sign in again."')
    const a = await account()
    const hosted = new Hosted(page)
    await page.goto('about:blank')
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await hosted.button('Use a code instead').click()
    await expect(hosted.codeField).toBeVisible()
    await page.reload()
    await expect(hosted.identifier).toBeVisible()
    await expect(hosted.identifier).toHaveValue('')
    await expect(page.getByText('That took too long. Sign in again.')).toBeVisible()
    await page.goBack()
    await expect(page).not.toHaveURL(/universal-login/)
  })
})
