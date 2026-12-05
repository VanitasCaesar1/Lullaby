// @vitest-environment jsdom
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router'
import type { Capabilities } from '@/lib/consoleRoles'
import { SidebarProvider } from '@/components/shadcn/sidebar'
import { AppSidebar } from './Sidebar'

const session = { member: true, role: 'admin' }
// What the server's matrix holds for an Admin: every capability a page names.
const caps = Object.fromEntries(
  ['stats.read', 'analytics.read', 'users.read', 'organizations.list', 'clients.read', 'access_catalog.read', 'developer_scopes.read',
    'authz.read', 'security_events.read', 'sessions.read', 'signing_keys.read', 'management_keys.read', 'secrets.read', 'audit.read',
    'webhooks.read', 'branding.read', 'messaging.read', 'providers.read', 'settings.read'].map((c) => [c, 'read_only']),
) as Capabilities
vi.mock('@/lib/auth', () => ({
  useAuth: () => [{ isConsoleMember: session.member, user: { id: 'u1', role: session.role, email: 'a@example.com' } }, { logout: () => {} }],
}))
vi.mock('@/lib/useConsoleCapabilities', () => ({ useConsoleCapabilities: () => caps }))
vi.mock('@/lib/color-mode', () => ({
  useColorMode: () => ({ mode: 'system', setMode: () => {} }),
  colorModeLabel: { system: 'System', light: 'Light', dark: 'Dark' },
}))
vi.mock('@/components/shell/EnvironmentBadge', () => ({ EnvironmentBadge: () => null }))

beforeAll(() => {
  Object.defineProperty(window, 'innerWidth', { configurable: true, value: 1280 })
  window.matchMedia ??= ((query: string) => ({
    matches: false, media: query, onchange: null,
    addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
  window.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver
})
beforeEach(() => {
  session.member = true
  session.role = 'admin'
})
afterEach(cleanup)

function Where() {
  return <output data-testid="where">{useLocation().pathname}</output>
}
function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <SidebarProvider>
        <AppSidebar />
        <Where />
      </SidebarProvider>
    </MemoryRouter>,
  )
}
const where = () => screen.getByTestId('where').textContent
const tabs = () => screen.queryAllByRole('tab')
const tabNamed = (name: string) => screen.getByRole('tab', { name })
const mainNav = () => screen.getByRole('navigation', { name: 'Main' })
const pageLink = (name: string) => within(mainNav()).queryByRole('link', { name })

describe('the sidebar tabs', () => {
  it('draws three tabs for a console member, the one of the route selected', () => {
    renderAt('/dashboard/users')
    expect(tabs().map((t) => t.getAttribute('aria-label'))).toEqual(['Console', 'Security', 'You'])
    expect(tabNamed('Console').getAttribute('aria-selected')).toBe('true')
    expect(within(mainNav()).getByRole('button', { name: 'People' })).toBeTruthy()
    expect(within(mainNav()).queryByRole('button', { name: 'Activity' })).toBeNull()
  })

  it.each([
    ['/dashboard/audit', 'Security', 'Activity'],
    ['/dashboard/security-events', 'Security', 'Security'],
    ['/account/sessions', 'You', null],
  ])('selects the tab of %s', (path, tab, section) => {
    renderAt(path)
    expect(tabNamed(tab).getAttribute('aria-selected')).toBe('true')
    if (section) expect(within(mainNav()).getByRole('button', { name: section })).toBeTruthy()
  })

  it('draws no strip for a person who is not a console member, only the account list', () => {
    session.member = false
    session.role = 'user'
    renderAt('/account/profile')
    expect(tabs()).toEqual([])
    expect(pageLink('My profile')?.getAttribute('aria-current')).toBe('page')
    expect(pageLink('Delete account')).toBeTruthy()
    expect(within(mainNav()).queryByRole('button', { name: 'People' })).toBeNull()
  })

  it('lists every account page flat under You', () => {
    renderAt('/account/profile')
    const labels = within(mainNav()).getAllByRole('link').map((a) => a.textContent)
    expect(labels).toHaveLength(15)
    expect(labels).toContain('Sign-in methods')
    expect(within(mainNav()).queryAllByRole('button')).toEqual([])
  })

  it('switches the list on a click without navigating', async () => {
    renderAt('/dashboard/users')
    fireEvent.click(tabNamed('Security'))
    await waitFor(() => expect(within(mainNav()).getByRole('button', { name: 'Activity' })).toBeTruthy())
    expect(tabNamed('Security').getAttribute('aria-selected')).toBe('true')
    expect(where()).toBe('/dashboard/users')
    // The old list is gone once its exit has ended (no animation event in jsdom: the fallback timer).
    await waitFor(() => expect(within(mainNav()).queryByRole('button', { name: 'People' })).toBeNull())
  })

  it('resets to the route\'s tab when the route changes', async () => {
    renderAt('/dashboard/users')
    fireEvent.click(tabNamed('You'))
    await waitFor(() => expect(pageLink('My profile')).toBeTruthy())
    fireEvent.click(pageLink('Sessions')!)
    expect(where()).toBe('/account/sessions')
    expect(tabNamed('You').getAttribute('aria-selected')).toBe('true')
    // Back to a console page by the search: the tab follows.
    fireEvent.keyDown(document, { key: 'k', ctrlKey: true })
    const input = await screen.findByRole('combobox', { name: 'Search pages' })
    fireEvent.change(input, { target: { value: 'users' } })
    await screen.findByRole('option', { name: /Users/ })
    fireEvent.keyDown(input, { key: 'Enter' })
    await waitFor(() => expect(where()).toBe('/dashboard/users'))
    await waitFor(() => expect(tabNamed('Console').getAttribute('aria-selected')).toBe('true'))
  })

  it('gives the icon-only tabs a name and keeps the current page marked', () => {
    renderAt('/dashboard/audit')
    for (const t of tabs()) expect(t.getAttribute('aria-label')).toBeTruthy()
    expect(pageLink('Audit logs')?.getAttribute('aria-current')).toBe('page')
  })

  it('moves between tabs with the arrow keys', async () => {
    renderAt('/dashboard/users')
    act(() => tabNamed('Console').focus())
    fireEvent.keyDown(tabNamed('Console'), { key: 'ArrowRight' })
    await waitFor(() => expect(document.activeElement).toBe(tabNamed('Security')))
    fireEvent.click(tabNamed('Security'))
    await waitFor(() => expect(tabNamed('Security').getAttribute('aria-selected')).toBe('true'))
  })
})
