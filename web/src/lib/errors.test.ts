import { describe, expect, it } from 'vitest'

import { ApiError, errorFromResponse } from './api'
import { friendlyError, isExistingFactorRefusal } from './api-helpers'
import { describeError, errorCode, serverText, waitText } from './errors'

describe('waitText', () => {
  it('says seconds, minutes or hours', () => {
    expect(waitText(0)).toBe('in 1 seconds')
    expect(waitText(45)).toBe('in 45 seconds')
    expect(waitText(180)).toBe('in 3 minutes')
    expect(waitText(4 * 3600)).toBe('in 4 hours')
  })
})

describe('errorCode', () => {
  it('reads the code from each body shape the server sends', () => {
    expect(errorCode(new ApiError(400, 'x', { error: 'invalid_proof' }))).toBe('invalid_proof')
    expect(errorCode(new ApiError(400, 'x', { code: 'origin_refused' }))).toBe('origin_refused')
    expect(errorCode(new ApiError(400, 'x', { error: { code: 'nested' } }))).toBe('nested')
  })

  it('has no code for a body without one, or for an error that is not an ApiError', () => {
    expect(errorCode(new ApiError(500, 'HTTP 500'))).toBeUndefined()
    expect(errorCode(new Error('invalid_proof'))).toBeUndefined()
  })
})

describe('describeError', () => {
  it('says when to try again after a 429', () => {
    expect(describeError(new ApiError(429, 'slow down', undefined, 120))).toBe('Too many attempts. Try again in 2 minutes.')
    expect(describeError(new ApiError(429, 'slow down'))).toBe('Too many attempts. Wait a few minutes and try again.')
  })

  it('rewords listed server texts and keeps other handler texts', () => {
    expect(serverText('Session not found')).toBe('That session has already ended.')
    expect(describeError(new ApiError(404, 'Session not found'))).toBe('That session has already ended.')
    expect(describeError(new ApiError(400, 'Enter a valid email address'))).toBe('Enter a valid email address')
  })

  it('falls back for a bare 5xx and a network failure', () => {
    expect(describeError(new ApiError(502, 'HTTP 502'))).toBe('Something went wrong. Try again.')
    expect(describeError(new TypeError('Failed to fetch'))).toBe('Could not reach the server. Check your connection and try again.')
  })
})

describe('errorFromResponse', () => {
  it('keeps the code of a coded answer in the body and its words as the message', async () => {
    const res = new Response(JSON.stringify({ error: 'existing_factor_sign_in_required', message: 'Sign in with it.' }), { status: 403 })
    const err = await errorFromResponse(res)
    expect(err.message).toBe('Sign in with it.')
    expect(errorCode(err)).toBe('existing_factor_sign_in_required')
  })

  it('reads the older text-only shape as the message', async () => {
    const err = await errorFromResponse(new Response(JSON.stringify({ error: 'Session not found' }), { status: 404 }))
    expect(err.message).toBe('Session not found')
  })
})

describe('isExistingFactorRefusal', () => {
  it('matches the code, not the words', () => {
    const coded = new ApiError(403, 'any words', { error: 'existing_factor_sign_in_required', message: 'any words' })
    expect(isExistingFactorRefusal(coded)).toBe(true)
    const phrase = new ApiError(403, 'Sign in with it to add another.', { error: 'Sign in with it to add another.' })
    expect(isExistingFactorRefusal(phrase)).toBe(false)
    expect(isExistingFactorRefusal(new ApiError(400, 'x', { error: 'existing_factor_sign_in_required' }))).toBe(false)
  })
})

describe('friendlyError', () => {
  it('sends an unconfirmed email to a code, not to "wrong password"', () => {
    const err = new ApiError(403, 'email_not_verified', { error: 'email_not_verified' })
    expect(friendlyError(err)).toBe("This email isn't confirmed yet. Sign in with a code sent to it instead.")
  })
})
