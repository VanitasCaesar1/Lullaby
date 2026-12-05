/**
 * The device flow (RFC 8628): a device shows a code, the person enters it on `/device` after signing in, approves,
 * and the device's poll gets its tokens.
 */
import { CLIENT_ID, DROPS_SECURE_COOKIES, MAIN_ORIGIN, dropsSecureCookiesOnLocalhost } from '../env'
import { expect, test } from '../fixtures'
import { call } from '../fixtures/api'
import { Hosted } from '../fixtures/hosted'

interface DeviceCode { device_code: string; user_code: string; verification_uri: string }

const poll = (deviceCode: string) =>
  fetch(`${MAIN_ORIGIN}/device/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: deviceCode, client_id: CLIENT_ID }),
  }).then(async (r) => ({ status: r.status, body: (await r.json()) as Record<string, unknown> }))

test.describe('device', () => {
  test('the person signs in, enters the code and approves; the device gets its tokens', async ({ page, account, ip, browserName }) => {
    test.skip(dropsSecureCookiesOnLocalhost(browserName), DROPS_SECURE_COOKIES)
    const a = await account()
    const device = await call<DeviceCode>('/device/code', { client_id: CLIENT_ID, scope: 'openid profile' }, { ip, form: true })
    const hosted = new Hosted(page)
    // The device's own link carries the code; a signed-out person signs in first and comes back to it.
    await page.goto(`/device?code=${device.user_code}`)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await expect(page.getByLabel('Device code')).toBeVisible()
    await hosted.axe('device/code')
    await hosted.button('Continue').click()
    await expect(page.getByText('This app wants to access your account')).toBeVisible()
    await hosted.axe('device/approve')
    expect((await poll(device.device_code)).body.error).toBe('authorization_pending')
    await hosted.button(/^(Approve|Allow)/).click()
    await expect(hosted.heading('Device connected')).toBeVisible()
    const done = await poll(device.device_code)
    expect(done.status).toBe(200)
    expect(done.body.access_token).toBeTruthy()
  })

  test('denying the sign-in tells the device', async ({ page, account, ip, browserName }) => {
    test.skip(dropsSecureCookiesOnLocalhost(browserName), DROPS_SECURE_COOKIES)
    const a = await account()
    const device = await call<DeviceCode>('/device/code', { client_id: CLIENT_ID }, { ip, form: true })
    const hosted = new Hosted(page)
    await page.goto(`/device?code=${device.user_code}`)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await hosted.button('Continue').click()
    await hosted.button('Deny').click()
    await expect(hosted.heading('Device not signed in')).toBeVisible()
    expect((await poll(device.device_code)).body.error).toBe('access_denied')
  })

  test('a code that does not exist is refused on the page', async ({ page, account }) => {
    const a = await account()
    const hosted = new Hosted(page)
    await page.goto('/device?code=ZZZZ-ZZZZ')
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await hosted.button('Continue').click()
    await expect(hosted.alert).toBeVisible()
  })

  test('a refresh on the approval goes back to the code step, and the code is still in the address', async ({ page, account, ip, browserName }) => {
    test.skip(dropsSecureCookiesOnLocalhost(browserName), DROPS_SECURE_COOKIES)
    const a = await account()
    const device = await call<DeviceCode>('/device/code', { client_id: CLIENT_ID, scope: 'openid' }, { ip, form: true })
    const hosted = new Hosted(page)
    await page.goto(`/device?code=${device.user_code}`)
    await hosted.identify(a.email)
    await hosted.signInWithPassword(a.password)
    await hosted.expectAt('device', 'device/code')
    await hosted.button('Continue').click()
    await expect(page.getByText('This app wants to access your account')).toBeVisible()
    await hosted.expectAt('device', 'device/approve')
    await page.reload()
    await expect(page.getByLabel('Device code')).toHaveValue(device.user_code)
    await hosted.expectAt('device', 'device/code')
  })
})
