import { describe, expect, it } from 'vitest'
import { FACTOR_ONLY } from './stepUpPurposes'

describe('factor-only step-up purposes', () => {
  it('changing a factor never offers a code to the phone or inbox ("sudo mode")', () => {
    for (const purpose of ['mfa_change', 'passkey_change', 'factor_enrol'] as const) {
      expect(FACTOR_ONLY.has(purpose), purpose).toBe(true)
    }
  })

  it('a first password still may be confirmed with a code', () => {
    expect(FACTOR_ONLY.has('password_change' as never)).toBe(false)
  })
})
