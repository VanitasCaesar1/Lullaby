import { describe, expect, it } from 'vitest'
import { cleanIdentifier, editDistance, suggestIdentifier } from './identifier-hint'

describe('cleanIdentifier', () => {
  it('drops spaces around and nothing else', () => {
    expect(cleanIdentifier('  ana@acme.com \t')).toBe('ana@acme.com')
    expect(cleanIdentifier('Ana@Acme.com')).toBe('Ana@Acme.com')
  })
})

describe('suggestIdentifier', () => {
  it('turns a comma before the ending into a dot', () => {
    expect(suggestIdentifier('chakravarthi@borrro,com')).toBe('chakravarthi@borrro.com')
    expect(suggestIdentifier(' ana@acme,co,uk ')).toBe('ana@acme.co.uk')
  })

  it('offers the common provider a typo is one or two keys from', () => {
    expect(suggestIdentifier('chakravarthi@gmial.com')).toBe('chakravarthi@gmail.com')
    expect(suggestIdentifier('ana@hotmial.com')).toBe('ana@hotmail.com')
    expect(suggestIdentifier('ana@yahooo.com')).toBe('ana@yahoo.com')
    expect(suggestIdentifier('ana@outlok.com')).toBe('ana@outlook.com')
    expect(suggestIdentifier('ana@gmailcom')).toBe('ana@gmail.com')
    expect(suggestIdentifier('ana@icloud.con')).toBe('ana@icloud.com')
  })

  it('fixes a mistyped ending on any domain', () => {
    expect(suggestIdentifier('ana@acme.con')).toBe('ana@acme.com')
    expect(suggestIdentifier('ana@acme.cmo')).toBe('ana@acme.com')
    expect(suggestIdentifier('ana@acme..com')).toBe('ana@acme.com')
  })

  it('leaves what may be intentional alone', () => {
    for (const ok of ['ana@gmail.com', 'ana@acme.com', 'ana@borrro.com', 'ana@acme.co', 'ana@ge.com', 'ana@mail.acme.io', 'Ana.Lima+id@Example.org']) {
      expect(suggestIdentifier(ok), ok).toBeNull()
    }
  })

  it('never touches the part before the @ or something that is not an email', () => {
    expect(suggestIdentifier('Ana.Lima@gmial.com')).toBe('Ana.Lima@gmail.com')
    for (const not of ['+14155550123', 'ana', '@gmail.com', 'a@b@gmail.com', 'ana smith@gmial.com', '']) {
      expect(suggestIdentifier(not), not).toBeNull()
    }
  })
})

describe('editDistance', () => {
  it('counts a swap of neighbours as one', () => {
    expect(editDistance('gmail.com', 'gmial.com')).toBe(1)
    expect(editDistance('gmail.com', 'gmail.com')).toBe(0)
    expect(editDistance('abc', 'abcdefgh')).toBe(4)
  })
})
