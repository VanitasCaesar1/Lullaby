/**
 * Sign-up (§1): a new address becomes an account only after its email code, and the person ends at the app. The code
 * is the `[test_mode]` code of the test identity.
 */
import { TEST_CODE } from '../env'
import { expect, PASSWORD, test } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

test.describe('sign-up', () => {
  test('a new address signs up with a password and its email code', async ({ page, app, identity }) => {
    const hosted = new Hosted(page)
    const req = app.request()
    await hosted.open(req.url)
    await hosted.identify(identity)
    await expect(hosted.heading('Create your account')).toBeVisible()
    await hosted.axe('sign-up/register')
    await hosted.register({ name: 'New Person', password: PASSWORD })
    await expect(hosted.codeField).toBeVisible()
    await hosted.axe('sign-up/email-code')
    await hosted.enterCode(TEST_CODE)
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect((await app.exchange(req, back.code!)).access_token).toBeTruthy()
  })

  test('the password the person types is checked before anything is sent', async ({ page, app, identity }) => {
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(identity)
    await hosted.register({ password: PASSWORD, confirm: `${PASSWORD}x` })
    await expect(hosted.alert).toContainText("Passwords don't match")
    await expect(hosted.heading('Create your account')).toBeVisible()
  })

  test('a password the policy refuses is explained', async ({ page, app, identity }) => {
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(identity)
    await hosted.register({ password: 'alllowercase' })
    // The server judges the password with the code (`/register/email/password`), so the refusal arrives after it.
    await hosted.enterCode(TEST_CODE)
    await expect(hosted.alert).toBeVisible()
    await expect(hosted.alert).toContainText(/password/i)
  })

  test('a wrong sign-up code stays on the step', async ({ page, app, identity }) => {
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(identity)
    await hosted.register({ password: PASSWORD })
    await hosted.enterCode('000000')
    await expect(hosted.alert).toBeVisible()
    await expect(hosted.codeField).toBeVisible()
  })

  test('an address that already has an account is taken to sign-in, not sign-up', async ({ page, app, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await hosted.open(app.request().url)
    await hosted.identify(a.email)
    await expect(hosted.heading('Create your account')).toHaveCount(0)
    await expect(hosted.passwordField).toBeVisible()
  })
})
