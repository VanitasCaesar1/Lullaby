import { afterEach, describe, expect, it } from 'vitest'

import { ApiError, errorFromResponse } from './api'
import { isExistingFactorRefusal } from './api-helpers'
import { codeText, describeError, errorCode, retryAfterSeconds, serverText, waitPhrase } from './errors'
import { CATALOGUES, resetLocale, setLocale } from './i18n'

describe('waitPhrase', () => {
  it('says seconds, minutes or hours in the page\'s language', () => {
    expect(waitPhrase(0)).toBe('in 1 second')
    expect(waitPhrase(45)).toBe('in 45 seconds')
    expect(waitPhrase(180)).toBe('in 3 minutes')
    expect(waitPhrase(4 * 3600)).toBe('in 4 hours')
    expect(waitPhrase(180, 'hi')).toContain('3')
  })
})

describe('errorCode', () => {
  it('reads the code from each body shape the server sends', () => {
    expect(errorCode(new ApiError(400, 'x', { error: 'invalid_proof', message: 'English' }))).toBe('invalid_proof')
    expect(errorCode(new ApiError(400, 'x', { code: 'origin_refused' }))).toBe('origin_refused')
    expect(errorCode(new ApiError(400, 'x', { error: { code: 'nested' } }))).toBe('nested')
  })

  it('has no code for a body without one, or for an error that is not an ApiError', () => {
    expect(errorCode(new ApiError(500, 'HTTP 500'))).toBeUndefined()
    expect(errorCode(new Error('invalid_proof'))).toBeUndefined()
    expect(errorCode('invalid_proof')).toBeUndefined()
  })
})

describe('retryAfterSeconds', () => {
  it('reads the body, else the header, on any status', () => {
    expect(retryAfterSeconds(new ApiError(403, 'x', { error: 'account_locked', retry_after: 120 }))).toBe(120)
    expect(retryAfterSeconds(new ApiError(429, 'x', undefined, 30))).toBe(30)
    expect(retryAfterSeconds(new ApiError(400, 'x', { error: 'invalid_code' }))).toBeNull()
    expect(retryAfterSeconds(new Error('x'))).toBeNull()
  })
})

describe('describeError', () => {
  afterEach(() => resetLocale())

  it('reads the catalogue by code, in the page\'s language', () => {
    const err = new ApiError(400, 'Invalid OTP code', { error: 'invalid_code', message: 'Invalid OTP code' })
    expect(describeError(err)).toBe(CATALOGUES.en['error.invalid_code'])
    setLocale('hi')
    expect(describeError(err)).toBe(CATALOGUES.hi['error.invalid_code'])
    expect(describeError(err)).not.toBe(CATALOGUES.en['error.invalid_code'])
    expect(codeText('invalid_code')).toBe(CATALOGUES.hi['error.invalid_code'])
    expect(codeText('no_such_code')).toBeUndefined()
  })

  it('fills {wait} from retry_after on a 403 lockout', () => {
    const err = new ApiError(403, 'locked', { error: 'account_locked', message: 'locked', retry_after: 120 })
    expect(describeError(err)).toBe(CATALOGUES.en['error.account_locked'].replace('{wait}', 'in 2 minutes'))
    setLocale('hi')
    expect(describeError(err)).toBe(CATALOGUES.hi['error.account_locked'].replace('{wait}', waitPhrase(120, 'hi')))
  })

  it('says "later" for a 429 that gave no wait', () => {
    const coded = new ApiError(429, 'slow', { error: 'rate_limited', message: 'slow' })
    expect(describeError(coded)).toBe('Too many attempts. Try again later.')
    expect(describeError(new ApiError(429, 'slow down'))).toBe('Too many attempts. Try again later.')
    expect(describeError(new ApiError(429, 'slow down', undefined, 120))).toBe('Too many attempts. Try again in 2 minutes.')
  })

  it('falls back in order: catalogue, console text, SERVER_TEXT, message, fallback', () => {
    // catalogue wins over the message
    expect(describeError(new ApiError(400, 'English words', { error: 'invalid_code', message: 'English words' }))).toBe("That code isn't right. Try again.")
    // a code the catalogue lacks: the console's text, then SERVER_TEXT, then the message
    expect(describeError(new ApiError(404, 'Session not found', { error: 'session_not_found', message: 'Session not found' }))).toBe('That session has already ended.')
    expect(serverText('session_not_found')).toBe('That session has already ended.')
    expect(describeError(new ApiError(400, 'Enter a valid email address'))).toBe('Enter a valid email address')
    expect(describeError(new ApiError(400, 'words', { error: 'unlisted_code', message: 'Words only the server has' }))).toBe('words')
    // nothing at all: the fallback
    expect(describeError(new Error(''), 'Custom fallback')).toBe('Custom fallback')
    expect(describeError('nope', 'Custom fallback')).toBe('Custom fallback')
    expect(describeError('nope')).toBe('Something went wrong. Try again.')
  })

  it('falls back for a bare 5xx and a network failure', () => {
    expect(describeError(new ApiError(502, 'HTTP 502'))).toBe('Something went wrong. Try again.')
    expect(describeError(new TypeError('Failed to fetch'))).toBe('Couldn\'t reach the server. Check your connection and try again.')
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
