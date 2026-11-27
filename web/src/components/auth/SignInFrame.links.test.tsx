// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

import { DEFAULT_BRAND, resetBrandCache, type Brand } from '@/lib/branding'
import { LegalLine, NoticeLink } from '@/pages/auth/signin-parts'
import { SignInFrame } from './SignInFrame'

const HOSTILE = 'javascript:alert(document.cookie)'

afterEach(() => {
  cleanup()
  document.getElementById('lullaby-brand-data')?.remove()
  window.history.replaceState(null, '', '/')
  resetBrandCache()
})

/** Every `href` and `src` on the page. */
function addresses(container: HTMLElement): string[] {
  return [...container.querySelectorAll('[href], [src]')].map((el) => el.getAttribute('href') ?? el.getAttribute('src') ?? '')
}

describe('the sign-in page never links or loads an unsafe address from the server', () => {
  it('drops a javascript: privacy link and a data: logo handed straight to the frame', () => {
    const brand: Brand = {
      ...DEFAULT_BRAND,
      name: 'Acme Notes',
      logoUrl: 'data:image/svg+xml,<svg onload=alert(1)>',
      iconUrl: '//evil.example/icon.png',
      privacyUrl: HOSTILE,
      termsUrl: 'https://notes.example/terms',
      supportUrl: 'JaVaScRiPt:alert(1)',
    }
    const { container } = render(
      <MemoryRouter>
        <SignInFrame brand={brand} preview>
          <p>card</p>
        </SignInFrame>
      </MemoryRouter>,
    )
    expect(screen.queryByRole('link', { name: 'Privacy' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Help' })).toBeNull()
    expect(screen.getByRole('link', { name: 'Terms' }).getAttribute('href')).toBe('https://notes.example/terms')
    expect(container.querySelector('img')).toBeNull()
    for (const a of addresses(container)) expect(a).not.toMatch(/^(javascript|data):|^\/\//i)
  })

  it('shows the legal line without a javascript: privacy link the app registered', () => {
    // The app's brand as the server injects it, holding a link saved before the server checked links.
    const data = document.createElement('script')
    data.type = 'application/json'
    data.id = 'lullaby-brand-data'
    data.textContent = JSON.stringify({
      deployment: { product_name: 'Lullaby' },
      app: { product_name: 'Lullaby', client_id: 'notes', app_name: 'Acme Notes', privacy_url: HOSTILE, terms_url: 'https://notes.example/terms' },
    })
    document.body.appendChild(data)
    window.history.replaceState(null, '', '/login?client_id=notes')
    const { container } = render(<LegalLine lead="By continuing, you agree to the" />)
    expect(screen.getByRole('link', { name: 'Terms' }).getAttribute('href')).toBe('https://notes.example/terms')
    expect(screen.queryByRole('link', { name: 'Privacy Policy' })).toBeNull()
    expect(addresses(container)).toEqual(['https://notes.example/terms'])
  })

  it('shows a terms notice whose address is unsafe as text, not as a link', () => {
    const { container, rerender } = render(<NoticeLink href={HOSTILE}>Terms of service</NoticeLink>)
    expect(screen.getByText('Terms of service')).toBeTruthy()
    expect(screen.queryByRole('link')).toBeNull()
    expect(addresses(container)).toEqual([])
    rerender(<NoticeLink href="/legal/terms">Terms of service</NoticeLink>)
    expect(screen.getByRole('link', { name: 'Terms of service' }).getAttribute('href')).toBe('/legal/terms')
  })
})
