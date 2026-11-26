// The setup-link portal (enterprise SSO phase D) and the owner's card. The portal's session is the patient role here:
// a signed-in context has the setup cookie, an anonymous one has only the link, so it lands on the code step.
const ok = (body) => ({ status: 200, body })
const bySession = (token, body) => (token ? ok(body) : { status: 401, body: { error: 'setup_session_required', message: 'Open the setup link again to continue' } })

const state = {
  org: { name: 'Apollo Hospitals', slug: 'apollo', kind: 'hospital' },
  intents: ['domain', 'sso'],
  expires_at: '2026-11-08T00:00:00Z',
  fresh: false,
  domains: [
    { id: 'd1', domain: 'apollo.example', verification_method: 'dns_text', verified: true, approved: false, removable: false },
    {
      id: 'd2', domain: 'apollo-labs.example', verification_method: 'dns_text', verified: false, approved: false, removable: true,
      verification_token: 'treato-verify-4f9c2d7a1b',
      instructions: 'Add a TXT record named _lullaby-verification.apollo-labs.example with the value shown, then press Verify.',
    },
  ],
  sso: {
    sp: {
      saml_entity_id: 'https://id.treatoapp.com/sso/saml/apollo/metadata',
      saml_acs_url: 'https://id.treatoapp.com/sso/saml/apollo/acs',
      saml_metadata_url: 'https://id.treatoapp.com/sso/saml/apollo/metadata',
      oidc_callback_url: 'https://id.treatoapp.com/sso/oidc/apollo/callback',
    },
    live: null,
    draft: { version: 3, status: 'editing', config: {}, diff: [{ field: 'idp_entity_id' }, { field: 'idp_sso_url' }], tested: { at: '2026-11-02T10:00:00Z' }, via_setup_link: true },
    tests: [{ id: 't1', status: 'verified', reason: null, email: 'a***@apollo.example', attributes: ['email', 'displayName'], idp_mfa: true, created_at: '2026-11-02T10:00:00Z' }],
  },
}

export const setupRoutes = [
  ['GET', /^\/setup\/state$/, (_m, { token }) => bySession(token, state)],
  ['POST', /^\/setup\/open$/, () => ok({ request_id: '00000000-0000-4000-8000-000000000001', contact_masked: 'i***@vendor.example' })],
  ['POST', /^\/setup\/verify$/, () => ok({ org: state.org, intents: state.intents, expires_at: state.expires_at })],
  ['DELETE', /^\/setup\/session$/, () => ({ status: 204, body: null })],
  ['GET', /^\/organizations\/([^/]+)\/setup-link$/, () => ok({
    link: {
      id: 'l1', state: 'active', contact_masked: 'i***@vendor.example', intents: ['domain', 'sso'],
      created_at: '2026-11-01T00:00:00Z', expires_at: '2026-11-08T00:00:00Z',
      progress: { domains: { added: 2, verified: 1, approved: 0 }, connection: 'submitted', directory: null },
    },
    available_intents: ['domain', 'sso'],
  })],
]
