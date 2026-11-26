// The owner's directory sync card (enterprise SSO phase E, E10b): a directory in `observing` with people in each link
// state, two groups and one token. Masked everywhere, as the server answers.
const ok = (body) => ({ status: 200, body })

const person = (n, name, email, state, extra = {}) => ({
  id: `00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}`, name, email_masked: email, user_name_masked: email ?? 'u***',
  phone_masked: null, active: true, link_state: state, linked: state === 'linked' || state === 'created',
  created_at: '2026-11-02T09:00:00Z', deactivated_at: null, groups: [], ...extra,
})

const people = [
  person(1, 'Asha Rao', 'a***@acme.example', 'pending_link', { groups: [{ id: 'g1', display_name: 'Engineers' }] }),
  person(2, 'Daniel Okafor', 'd***@acme.example', 'pending_create', { groups: [{ id: 'g1', display_name: 'Engineers' }] }),
  person(3, 'Sofia Lindqvist', 's***@acme.example', 'conflict'),
  person(4, 'Kenji Mori', 'k***@outside.example', 'unlinked', { active: false, deactivated_at: '2026-11-02T10:00:00Z' }),
  person(5, 'Maria Gonzalez', 'm***@acme.example', 'linked', { groups: [{ id: 'g2', display_name: 'Designers' }] }),
]

const summary = {
  id: '5c0a7a4e-2f1d-4f0a-9d6e-111111111111',
  base_url: 'https://id.example.com/scim/v2/5c0a7a4e-2f1d-4f0a-9d6e-111111111111',
  state: 'observing', resume_state: null, seat_rule: 'mapped_groups', dry_run_at: null, authoritative_at: null,
  created_at: '2026-11-01T09:00:00Z',
  counts: { users: 5, active: 4, groups: 2, pending_create: 1, created: 0, linked: 1, pending_link: 1, unlinked: 1, conflict: 1 },
  tokens: [{ id: 't1', label: 'Entra ID', created_at: '2026-11-01T09:05:00Z', last_used_at: '2026-11-02T08:00:00Z', revoked_at: null }],
  queue: { pending: 3, failed: 0 },
  last_errors: [{ at: '2026-11-02T09:30:00Z', method: 'POST', route: '/scim/v2/:directory_id/Users', status: 409, scim_type: 'uniqueness', detail: 'userName is already taken.' }],
}

export const directoryRoutes = [
  ['GET', /^\/organizations\/([^/]+)\/directory$/, () => ok(summary)],
  ['GET', /^\/organizations\/([^/]+)\/directory\/users$/, () => ok({ total: people.length, offset: 0, limit: 25, users: people })],
  ['GET', /^\/organizations\/([^/]+)\/directory\/groups$/, () => ok({
    total: 2, offset: 0, limit: 25,
    groups: [
      { id: 'g1', display_name: 'Engineers', members: 2, mappings: [{ id: 'm1', role_id: 'r1', role: 'member', grants_admin: false }] },
      { id: 'g2', display_name: 'Designers', members: 1, mappings: [] },
    ],
  })],
]
