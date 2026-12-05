// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

const state = vi.hoisted(() => ({ role: 'admin', caps: {} as Record<string, string> }))
const users = vi.hoisted(() => vi.fn())

vi.mock('@/lib/api', async (original) => ({ ...(await original<object>()), adminApi: { users } }))
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ user: { id: 'me', role: state.role } }] }))
vi.mock('@/lib/useConsoleCapabilities', () => ({ useConsoleCapabilities: () => state.caps }))

import Users from './Users'

const person = (over: object) => ({
  id: 'u1', email: 'asha@example.com', email_verified: true, name: 'Asha Verma', status: 'active', role: 'user',
  created_at: '2026-11-01T00:00:00Z', mfa_enabled: false, failed_login_attempts: 0, ...over,
})

// Base UI opens its menu on a primary-button press, the way a mouse does.
function press(el: Element) {
  fireEvent.pointerDown(el, { button: 0, pointerType: 'mouse' })
  fireEvent.mouseDown(el, { button: 0 })
  fireEvent.pointerUp(el, { button: 0, pointerType: 'mouse' })
  fireEvent.mouseUp(el, { button: 0 })
  fireEvent.click(el, { button: 0 })
}

afterEach(() => { cleanup(); vi.clearAllMocks() })

describe('Users, the row menu', () => {
  it('offers View, the status change and Delete behind each one\'s check, the destructive one last', async () => {
    state.caps = { 'users.status': 'admin', 'users.delete': 'admin', 'users.unlock': 'admin' }
    users.mockResolvedValue({ users: [person({}), person({ id: 'u2', name: 'Ben Cole', email: 'ben@example.com', status: 'suspended' })], total: 2 })
    render(<MemoryRouter><Users /></MemoryRouter>)
    press(await screen.findByRole('button', { name: 'Actions for Asha Verma' }))
    expect((await screen.findAllByRole('menuitem')).map((i) => i.textContent)).toEqual(['View', 'Suspend', 'Delete'])
    cleanup()
    render(<MemoryRouter><Users /></MemoryRouter>)
    press(await screen.findByRole('button', { name: 'Actions for Ben Cole' }))
    expect((await screen.findAllByRole('menuitem')).map((i) => i.textContent)).toEqual(['View', 'Reactivate', 'Delete'])
  })

  it('leaves out what the role may not do, and opens the same confirmation', async () => {
    state.caps = {}
    users.mockResolvedValue({ users: [person({})], total: 1 })
    render(<MemoryRouter><Users /></MemoryRouter>)
    // Only View is allowed, so it is a labelled text action, not a menu.
    expect(await screen.findByRole('button', { name: 'View' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Actions for/ })).toBeNull()
    cleanup()

    state.caps = { 'users.status': 'admin', 'users.delete': 'admin' }
    render(<MemoryRouter><Users /></MemoryRouter>)
    press(await screen.findByRole('button', { name: 'Actions for Asha Verma' }))
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Suspend' }))
    expect(await screen.findByRole('dialog')).toBeTruthy()
    expect(within(screen.getByRole('dialog')).getByRole('heading', { name: /Suspend asha@example.com/ })).toBeTruthy()
  })

  it('writes a role as text and a status as a word', async () => {
    state.caps = {}
    users.mockResolvedValue({ users: [person({ role: 'superadmin' }), person({ id: 'u2', name: 'Ben Cole', status: 'suspended' })], total: 2 })
    render(<MemoryRouter><Users /></MemoryRouter>)
    const owner = (await screen.findAllByText('Owner'))[0]
    expect(owner.className).toContain('font-medium')
    expect(screen.getAllByText('User')[0].className).toContain('text-[var(--lx-fg-muted)]')
    expect(screen.getByText('suspended').getAttribute('data-tone')).toBe('danger')
    expect(screen.getByText('active').getAttribute('data-tone')).toBe('neutral')
  })
})
