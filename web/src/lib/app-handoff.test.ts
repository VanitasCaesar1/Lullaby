import { describe, expect, it } from 'vitest'
import { HANDOFF_OPEN_MS, shouldHandOff, handoffView, heldHandoff, holdHandoff } from './app-handoff'

const LINK = 'acme-desktop://auth/callback?code=abc&state=xyz'
const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15'
const WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36'
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148'
const ANDROID = 'Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Mobile Safari/537.36'

describe('shouldHandOff', () => {
  it('hands an app link to the desktop app on a computer', () => {
    expect(shouldHandOff(LINK, MAC)).toBe(true)
    expect(shouldHandOff('ACME-DESKTOP://auth/callback?code=a', WINDOWS)).toBe(true)
  })

  it('keeps the direct jump on phones and tablets, where the in-app browser catches the link', () => {
    expect(shouldHandOff(LINK, IPHONE)).toBe(false)
    expect(shouldHandOff(LINK, ANDROID)).toBe(false)
  })

  it('never hands off a web address or a scheme that runs code', () => {
    expect(shouldHandOff('https://app.example.com/cb?code=a', MAC)).toBe(false)
    expect(shouldHandOff('http://localhost:3000/cb?code=a', MAC)).toBe(false)
    expect(shouldHandOff('javascript:alert(1)', MAC)).toBe(false)
    expect(shouldHandOff('data:text/html,x', MAC)).toBe(false)
    expect(shouldHandOff('/relative/cb', MAC)).toBe(false)
    expect(shouldHandOff('', MAC)).toBe(false)
  })
})

describe('held hand-off', () => {
  it('keeps the link in memory for the page', () => {
    holdHandoff({ url: LINK, clientId: 'acme-desktop', at: 1 })
    expect(heldHandoff()).toEqual({ url: LINK, clientId: 'acme-desktop', at: 1 })
  })
})

describe('handoffView', () => {
  const at = 1_000_000
  const handoff = { url: LINK, clientId: 'acme-desktop', at }

  it('offers the app until shortly before the code expires', () => {
    expect(handoffView(handoff, at)).toBe('open')
    expect(handoffView(handoff, at + HANDOFF_OPEN_MS - 1)).toBe('open')
    expect(handoffView(handoff, at + HANDOFF_OPEN_MS)).toBe('expired')
  })

  it('says the app is being told when the link carries an error', () => {
    expect(handoffView({ ...handoff, url: 'acme-desktop://auth/callback?error=access_denied&state=x' }, at)).toBe('refused')
  })

  it('has nothing to offer when nothing is held', () => {
    expect(handoffView(null, at)).toBe('none')
  })
})
