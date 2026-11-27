import { afterEach, describe, expect, it, vi } from 'vitest'
import { safeUrl } from './safeUrl'

const ASSET = `/branding/assets/${'a'.repeat(64)}.png`

describe('safeUrl', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('allows https, paths on this site and uploaded brand assets', () => {
    expect(safeUrl('https://acme.example/privacy')).toBe('https://acme.example/privacy')
    expect(safeUrl('  https://acme.example/logo.png?v=1#x ')).toBe('https://acme.example/logo.png?v=1#x')
    expect(safeUrl('/legal/terms')).toBe('/legal/terms')
    expect(safeUrl(ASSET)).toBe(ASSET)
  })

  it('refuses script, data, other schemes and other sites by any spelling', () => {
    for (const bad of [
      'javascript:alert(1)',
      'JaVaScRiPt:alert(1)',
      ' javascript:alert(1)',
      'java\tscript:alert(1)',
      'java\nscript:alert(1)',
      '\u0000javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'data:image/svg+xml,<svg onload=alert(1)>',
      'vbscript:msgbox(1)',
      'blob:https://acme.example/x',
      'file:///etc/passwd',
      'http://evil.example/x',
      '//evil.example/x',
      '/\\evil.example/x',
      '\\\\evil.example\\x',
      'https://user:pass@acme.example/',
      'https://acme.example/pri vacy',
      'relative/path',
      '#top',
      '',
      '   ',
      `https://acme.example/${'x'.repeat(2048)}`,
    ]) {
      expect(safeUrl(bad), JSON.stringify(bad)).toBeNull()
    }
    for (const notText of [null, undefined, 42, {}, ['https://acme.example']]) {
      expect(safeUrl(notText)).toBeNull()
    }
  })

  it('allows plain http only on the page’s own origin', () => {
    vi.stubGlobal('location', new URL('http://localhost:5173/login'))
    vi.stubGlobal('window', { location: new URL('http://localhost:5173/login') })
    expect(safeUrl('http://localhost:5173/branding/x.png')).toBe('http://localhost:5173/branding/x.png')
    expect(safeUrl('http://localhost:3000/x.png')).toBeNull()
    expect(safeUrl('http://evil.example/x.png')).toBeNull()
  })
})
