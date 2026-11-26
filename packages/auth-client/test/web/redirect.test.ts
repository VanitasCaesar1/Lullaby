import { describe, expect, test } from 'vitest';

import { DEFAULT_LANDING, safeRedirectPath } from '../../src/web';

describe('safeRedirectPath', () => {
  test('keeps a path of this site, with its query and hash', () => {
    expect(safeRedirectPath('/dashboard/queue?day=1#top')).toBe('/dashboard/queue?day=1#top');
    expect(safeRedirectPath('/a')).toBe('/a');
  });

  test.each([
    'https://evil.example',
    '//evil.example',
    '/\\evil.example',
    '\\\\evil.example',
    'javascript:alert(1)',
    'evil.example',
    'dashboard',
    '',
    ' //evil.example',
    '/ok\n/x',
    '/ok\r\nSet-Cookie: a=b',
    '/\tx',
    '/.//evil.example',
    '/%2e//evil.example',
    '/a/..//evil.example',
    '/a/%5cevil',
    '/a%5Cevil',
  ])('turns %j into the landing page', (value) => {
    expect(safeRedirectPath(value)).toBe(DEFAULT_LANDING);
  });

  test('refuses non-strings and very long values', () => {
    expect(safeRedirectPath(undefined)).toBe(DEFAULT_LANDING);
    expect(safeRedirectPath(42)).toBe(DEFAULT_LANDING);
    expect(safeRedirectPath('/' + 'a'.repeat(3000))).toBe(DEFAULT_LANDING);
  });

  test('the landing page is the app\'s choice', () => {
    expect(safeRedirectPath('https://evil.example', { fallback: '/home' })).toBe('/home');
    expect(safeRedirectPath('/ok', { fallback: '/home' })).toBe('/ok');
  });

  test('never returns something that starts with // or holds a backslash', () => {
    for (const value of ['/.//x', '/a/..//x', '/%2e/%2e//x', '/a/../..//x']) {
      const out = safeRedirectPath(value);
      expect(out.startsWith('//')).toBe(false);
      expect(out.includes('\\')).toBe(false);
    }
  });
});
