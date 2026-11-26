import { describe, expect, it } from 'vitest'
import { DEFAULT_PRODUCT_NAME, productNameOf } from './product'

describe('the product name', () => {
  it('is the server branding name when it gives one', () => {
    expect(productNameOf({ product_name: 'Acme ID' })).toBe('Acme ID')
    expect(productNameOf({ product_name: '  Acme ID ' })).toBe('Acme ID')
  })
  it('is Lullaby otherwise', () => {
    expect(DEFAULT_PRODUCT_NAME).toBe('Lullaby')
    expect(productNameOf({ product_name: '' })).toBe('Lullaby')
    expect(productNameOf({})).toBe('Lullaby')
    expect(productNameOf(null)).toBe('Lullaby')
  })
})
