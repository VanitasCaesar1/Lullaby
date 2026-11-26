// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { OutboxStatus, ReconcileReport, ReconcileRun } from '@/lib/permissionsSync'

const api = vi.hoisted(() => ({
  getAuthzOutbox: vi.fn(), getReconcileRun: vi.fn(), retryAuthzOutboxRow: vi.fn(), startAuthzReconcile: vi.fn(),
}))
const session = vi.hoisted(() => ({ role: 'admin', caps: null as Record<string, string> | null }))
const stepUp = vi.hoisted(() => ({ purposes: [] as unknown[] }))

vi.mock('@/lib/api-helpers', async (original) => {
  const real = await original<typeof import('@/lib/api-helpers')>()
  return { ...real, ...api }
})
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ isAdmin: true, user: { id: 'u1', role: session.role } }] }))
vi.mock('@/lib/useConsoleCapabilities', () => ({ useConsoleCapabilities: () => session.caps }))
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: (purpose: unknown) => {
    stepUp.purposes.push(purpose)
    return { ready: true, collect: async () => 'proof', answer: async () => ({ proof: 'proof' }), fields: null }
  },
}))

import PermissionsSync from './PermissionsSync'
import { AdminApiError } from '@/lib/api-helpers'

const CAPS = { 'authz.read': 'admin', 'authz.repair': 'admin' }

const run = (over: Partial<ReconcileRun> = {}): ReconcileRun => ({
  id: 7, trigger: 'scheduled', mode: 'report', started_at: '2026-11-06T09:00:00Z', finished_at: '2026-11-06T09:00:04Z',
  keys_checked: 2870, keys_drifted: 41, tuples_to_write: 3, tuples_to_delete: 41, error: null, ...over,
})
const status = (over: Partial<OutboxStatus> = {}): OutboxStatus => ({
  configured: true, pending: 2, processing: 0, failed: 1, writer_enabled: false, reconcile_apply: false,
  reconcile: { last: run(), last_unclean_at: '2026-11-06T09:00:04Z', first_run_at: '2026-11-05T09:00:04Z' },
  failed_rows: [{
    id: 31, kind: 'membership', organization_id: '0b6c5f7a-1111-4222-8333-444455556666', user_id: '9d8e7f6a-1111-4222-8333-444455556666',
    attempts: 5, last_error: 'openfga unreachable', last_attempt_at: '2026-11-06T08:00:00Z',
  }],
  ...over,
})
const report = (over: Partial<ReconcileReport> = {}): ReconcileReport => ({
  run: run(),
  // Deliberately not in the server's order: the page sorts.
  groups: [
    { relation: 'organization#owner', would_write: 3, would_delete: 0 },
    { relation: 'role#assignee', would_write: 0, would_delete: 37 },
    { relation: 'organization#member', would_write: 0, would_delete: 4 },
  ],
  detail: {
    key_cap: 500, truncated: false,
    tuples: [{
      key_kind: 'global_roles', organization_id: null, user_id: '9d8e7f6a-1111-4222-8333-444455556666',
      action: 'delete', relation: 'assignee', object: 'role:auditor', user: 'user:9d8e7f6a',
    }],
  },
  ...over,
})
const notFound = () => new AdminApiError(404, 'No such reconcile run')

beforeEach(() => {
  session.role = 'admin'
  session.caps = CAPS
  stepUp.purposes = []
  api.getAuthzOutbox.mockResolvedValue(status())
  api.getReconcileRun.mockResolvedValue(report())
})
afterEach(() => { cleanup(); vi.clearAllMocks() })

describe('Permissions sync, status', () => {
  it('shows the writer and apply switches, the counts and the last reconcile', async () => {
    render(<PermissionsSync pollMs={5} />)
    await screen.findByText('Last reconcile')
    const row = (label: string) => screen.getByText(label, { selector: 'dt' }).parentElement!
    expect(row('Writer').textContent).toContain('Off')
    expect(row('Reconcile apply').textContent).toContain('Off')
    expect(row('Reconcile apply').textContent).toContain('A reconcile only reports.')
    expect(row('Pending').textContent).toContain('2')
    expect(row('Failed').textContent).toContain('1')
    expect(row('Keys checked').textContent).toContain('2,870')
    expect(row('Keys drifted').textContent).toContain('41')
    expect(screen.getByText('Last unclean run')).toBeTruthy()
    expect(screen.getByText('First run')).toBeTruthy()
  })

  it('lists failed rows with the error and shows an empty state when there are none', async () => {
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText(/Membership · row 31/)).toBeTruthy()
    expect(screen.getByText(/openfga unreachable/)).toBeTruthy()
    cleanup()
    api.getAuthzOutbox.mockResolvedValue(status({ failed: 0, failed_rows: [] }))
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText('Nothing has failed')).toBeTruthy()
  })

  it('says the mirror is not configured and offers nothing else when the server has none', async () => {
    api.getAuthzOutbox.mockResolvedValue(status({ configured: false }))
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText('OpenFGA mirror not configured')).toBeTruthy()
    expect(screen.queryByText('Last reconcile')).toBeNull()
    expect(screen.queryByRole('button', { name: /report-only check/ })).toBeNull()
  })

  it('says so when no run exists', async () => {
    api.getAuthzOutbox.mockResolvedValue(status({ reconcile: { last: null, last_unclean_at: null, first_run_at: null } }))
    api.getReconcileRun.mockRejectedValue(notFound())
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText('No report yet')).toBeTruthy()
    expect(screen.getByText('No reconcile has run yet.')).toBeTruthy()
  })
})

describe('Permissions sync, latest report', () => {
  it('lists groups with the largest deletes first and marks deletes as the risk', async () => {
    render(<PermissionsSync pollMs={5} />)
    const list = await screen.findByLabelText('Drift by relation')
    const names = Array.from(list.querySelectorAll('code')).map((c) => c.textContent)
    expect(names).toEqual(['role#assignee', 'organization#member', 'organization#owner'])
    expect(within(list).getByText('would delete 37, write 0')).toBeTruthy()
    expect(within(list).getByText('37 to delete')).toBeTruthy()
    expect(within(list).queryByText(/0 to delete/)).toBeNull()
    expect(screen.getByText('Tuples to delete').nextSibling?.textContent).toBe('41')
  })

  it('keeps the tuple detail collapsed until asked', async () => {
    render(<PermissionsSync pollMs={5} />)
    const toggle = await screen.findByRole('button', { name: /Show tuples/ })
    expect(screen.queryByText('user:9d8e7f6a')).toBeNull()
    fireEvent.click(toggle)
    expect(screen.getByText('user:9d8e7f6a')).toBeTruthy()
    expect(screen.getByRole('button', { name: /Hide tuples/ }).getAttribute('aria-expanded')).toBe('true')
  })

  it('shows the checklist as read-only text, with no control that changes the environment', async () => {
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText('Before turning the writer on')).toBeTruthy()
    expect(screen.getByText('Turn apply on last')).toBeTruthy()
    expect(screen.queryByRole('switch')).toBeNull()
  })
})

describe('Permissions sync, report-only check', () => {
  it('asks for a console_authz_repair proof, posts dry_run, and polls until the new run appears', async () => {
    api.startAuthzReconcile.mockResolvedValue({ mode: 'dry_run' })
    const fresh = report({ run: run({ id: 8, trigger: 'admin', mode: 'dry_run', keys_drifted: 0, tuples_to_delete: 0, tuples_to_write: 0 }), groups: [] })
    // The old run twice (the check has not landed yet), then the new one.
    api.getReconcileRun
      .mockResolvedValueOnce(report())
      .mockResolvedValueOnce(report())
      .mockResolvedValueOnce(report())
      .mockResolvedValue(fresh)
    render(<PermissionsSync pollMs={5} />)
    fireEvent.click(await screen.findByRole('button', { name: /Run report-only check/ }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByText(/reads OpenFGA/)).toBeTruthy()
    expect(within(dialog).getByText(/changes nothing/)).toBeTruthy()
    expect(stepUp.purposes).toContain('console_authz_repair')
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Run check' }))
    await waitFor(() => expect(api.startAuthzReconcile).toHaveBeenCalledWith(true, 'proof'))
    expect(await screen.findByText('The check finished. Nothing was changed.')).toBeTruthy()
    // 1 for load, then at least 2 polls that saw the old run before the new one.
    expect(api.getReconcileRun.mock.calls.length).toBeGreaterThanOrEqual(4)
    expect(api.getReconcileRun).toHaveBeenLastCalledWith('latest')
    expect(await screen.findByText('OpenFGA and the tables agree.', { exact: false })).toBeTruthy()
    expect(screen.queryByText('would delete 37, write 0')).toBeNull()
  })

  it('shows the server\'s refusal in the dialog and does not poll', async () => {
    api.startAuthzReconcile.mockRejectedValue(new AdminApiError(409, 'A reconcile is already running'))
    render(<PermissionsSync pollMs={5} />)
    fireEvent.click(await screen.findByRole('button', { name: /Run report-only check/ }))
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Run check' }))
    expect(await screen.findByText(/already running/)).toBeTruthy()
    expect(api.getReconcileRun).toHaveBeenCalledTimes(1)
  })
})

describe('Permissions sync, retry', () => {
  it('retries a failed row with a console_authz_repair proof', async () => {
    api.retryAuthzOutboxRow.mockResolvedValue(undefined)
    render(<PermissionsSync pollMs={5} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Retry row 31' }))
    expect(stepUp.purposes).toContain('console_authz_repair')
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(api.retryAuthzOutboxRow).toHaveBeenCalledWith(31, 'proof'))
    expect(await screen.findByText(/Row 31 is queued again/)).toBeTruthy()
    await waitFor(() => expect(api.getAuthzOutbox).toHaveBeenCalledTimes(2))
  })

  it('shows the 404 when the row is no longer failed', async () => {
    api.retryAuthzOutboxRow.mockRejectedValue(new AdminApiError(404, 'No failed outbox row with that id'))
    render(<PermissionsSync pollMs={5} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Retry row 31' }))
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText(/No failed outbox row/)).toBeTruthy()
  })
})

describe('Permissions sync, who sees it', () => {
  it('shows nothing and asks the server for nothing without the read capability', async () => {
    session.role = 'support'
    session.caps = { ...CAPS, 'authz.read': 'admin' }
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText('Not available for your role')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Run report-only check/ })).toBeNull()
    expect(api.getAuthzOutbox).not.toHaveBeenCalled()
  })

  it('shows no capability at all as hidden too (the server did not name it)', async () => {
    session.caps = { 'stats.read': 'read_only' }
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText('Not available for your role')).toBeTruthy()
  })

  it('reads for a role that may read but not repair, with no buttons that change anything', async () => {
    session.role = 'support'
    session.caps = { 'authz.read': 'support', 'authz.repair': 'admin' }
    render(<PermissionsSync pollMs={5} />)
    expect(await screen.findByText(/Membership · row 31/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Run report-only check/ })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Retry row 31' })).toBeNull()
  })
})
