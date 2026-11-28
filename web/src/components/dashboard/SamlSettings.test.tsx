// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { Organization, SsoConfig } from '@/lib/api'

const api = vi.hoisted(() => ({
  prepareSaml: vi.fn(),
  rotateSpKey: vi.fn(),
  promoteSpKey: vi.fn(),
  cancelNextSpKey: vi.fn(),
  revokeSpKey: vi.fn(),
  configureSaml: vi.fn(),
  refreshSamlMetadata: vi.fn(),
}))

vi.mock('@/lib/api', async (original) => ({
  ...(await original<object>()),
  orgApi: api,
  clientApi: { list: vi.fn().mockResolvedValue([]) },
}))
// The proof is the step-up component's business (tested with it); here it is always ready.
const stepUpPurposes: string[] = []
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: (purpose?: string) => {
    if (purpose) stepUpPurposes.push(purpose)
    return { ready: true, collect: async () => 'proof', answer: async () => ({ proof: 'proof' }), fields: null }
  },
}))

import SamlSettings from './SamlSettings'
import type { SpKeyActor } from '@/lib/samlSp'

const org = { id: 'o1', name: 'Acme', slug: 'acme' } as unknown as Organization

const ready = {
  status: 'ready' as const,
  certificate_sha256: 'ab'.repeat(32),
  certificate_expires_at: '2031-11-01T00:00:00Z',
}

function config(extra: Partial<SsoConfig> = {}): SsoConfig {
  return {
    type: 'saml', enabled: true, entity_id: 'https://id.example/sso/saml/acme/metadata',
    acs_url: 'https://id.example/sso/saml/acme/acs', metadata_url: 'https://id.example/sso/saml/acme/metadata',
    slo_url: 'https://id.example/sso/saml/acme/slo', sp_key: ready, idp_slo_url: 'https://idp.example/slo', ...extra,
  }
}

// `spKeyActor` is what the server said about the caller (`sp_key.change_as`): an owner by default.
function show(c: SsoConfig | null, needsProof = false, spKeyActor: SpKeyActor | null = 'owner') {
  return render(<SamlSettings org={org} config={c} needsProof={needsProof} spKeyActor={spKeyActor} onChanged={() => undefined} />)
}

describe('the SP key on the SAML tab', () => {
  afterEach(() => { cleanup(); vi.clearAllMocks(); stepUpPurposes.length = 0 })

  it('shows the fingerprint, a metadata download and the single logout URL for a connection with a key', () => {
    show(config())
    const panel = screen.getByTestId('sp-key-ready')
    expect(panel.textContent).toContain(Array(32).fill('AB').join(':'))
    const link = screen.getByRole('link', { name: /Download metadata/ }) as HTMLAnchorElement
    expect(link.getAttribute('download')).toBe('lullaby-acme-saml-metadata.xml')
    expect(link.getAttribute('href')).toBe('https://id.example/sso/saml/acme/metadata')
    expect(document.body.textContent).toContain('https://id.example/sso/saml/acme/slo')
    expect(screen.getByTestId('slo-state').textContent).toContain('Give your identity provider the single logout URL')
  })

  it('says the IdP logout URL is missing, and what that costs', () => {
    show(config({ idp_slo_url: null }))
    expect(screen.getByTestId('slo-state').textContent).toContain('IdP logout URL missing')
    expect(screen.getByTestId('slo-state').textContent).toContain('ends sessions on a signed logout request')
  })

  it('offers Prepare for a live connection with no key, and calls prepare', async () => {
    api.prepareSaml.mockResolvedValue({ created: true, sp_key: ready, metadata_url: 'x' })
    show(config({ sp_key: { status: 'none' } }))
    expect(document.body.textContent).toContain('Turn on signed requests and single logout')
    expect(screen.getByTestId('slo-state').textContent).toContain('Prepare the connection first')
    fireEvent.click(screen.getByRole('button', { name: /Prepare/ }))
    await waitFor(() => expect(api.prepareSaml).toHaveBeenCalledWith('o1'))
    await waitFor(() => expect(screen.getByTestId('sp-key-ready')).toBeTruthy())
  })

  it('says this server cannot hold a key, and disables the signing switch', () => {
    show(config({ sp_key: { status: 'unavailable' } }))
    expect(document.body.textContent).toContain('cannot hold a signing key')
    expect(screen.queryByRole('button', { name: /Prepare/ })).toBeNull()
    const sign = screen.getByRole('switch', { name: 'Sign requests' })
    expect(sign.hasAttribute('data-disabled') || sign.getAttribute('aria-disabled') === 'true').toBe(true)
  })

  it('sends sign_requests only after the switch is touched', async () => {
    api.configureSaml.mockResolvedValue({ message: 'ok', draft: { version: 2 } })
    show(config({ idp_metadata_url: 'https://idp.example/metadata', sign_requests: false }))
    fireEvent.click(screen.getByRole('button', { name: /Save SAML draft/ }))
    await waitFor(() => expect(api.configureSaml).toHaveBeenCalledTimes(1))
    expect(api.configureSaml.mock.calls[0][1]).not.toHaveProperty('sign_requests')
    fireEvent.click(screen.getByRole('switch', { name: 'Sign requests' }))
    fireEvent.click(screen.getByRole('button', { name: /Save SAML draft/ }))
    await waitFor(() => expect(api.configureSaml).toHaveBeenCalledTimes(2))
    expect(api.configureSaml.mock.calls[1][1]).toMatchObject({ sign_requests: true })
  })

  it('names the note a save made, such as signing turned on by the IdP', async () => {
    api.configureSaml.mockResolvedValue({
      message: 'ok', draft: { version: 2 }, sign_requests: true,
      notes: ["Signed requests are on because your IdP's metadata asks for them"],
    })
    show(config({ idp_metadata_url: 'https://idp.example/metadata' }))
    fireEvent.click(screen.getByRole('button', { name: /Save SAML draft/ }))
    await waitFor(() => expect(document.body.textContent).toContain("because your IdP's metadata asks for them"))
  })
})

describe('the SP key steps', () => {
  afterEach(() => { cleanup(); vi.clearAllMocks(); stepUpPurposes.length = 0 })

  it('publish, with the owner purpose, then the dialog confirms with the proof', async () => {
    api.rotateSpKey.mockResolvedValue({ metadata_url: 'x', sp_key: { ...ready, next: { certificate_sha256: 'cd'.repeat(32) } } })
    show(config())
    fireEvent.click(screen.getByRole('button', { name: 'Publish a new key' }))
    expect(await screen.findByText('Publish a new SP key?')).toBeTruthy()
    expect(stepUpPurposes).toContain('sso_sp_key_change')
    fireEvent.click(screen.getByRole('button', { name: 'Publish new key' }))
    await waitFor(() => expect(api.rotateSpKey).toHaveBeenCalledWith('o1', 'proof'))
    // The panel now shows the waiting key and the switch and drop buttons.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Switch to the new key' })).toBeTruthy())
    expect(screen.getByTestId('sp-key-ready').textContent).toContain('A new SP key is published')
  })

  it('uses the console purpose for a platform admin acting by power', async () => {
    show(config(), true, 'platform_admin')
    fireEvent.click(screen.getByRole('button', { name: 'Publish a new key' }))
    await screen.findByText('Publish a new SP key?')
    expect(stepUpPurposes).toContain('console_org_sp_key_change')
    expect(stepUpPurposes).not.toContain('sso_sp_key_change')
  })

  it('a co-owner who is not the primary owner still uses the owner purpose', async () => {
    // `needsProof` is true for anyone who is not the primary owner, a co-owner included: it says how a
    // save is paid for, not who may change the key. The server treats an owner seat as an owner.
    show(config(), true, 'owner')
    fireEvent.click(screen.getByRole('button', { name: 'Publish a new key' }))
    await screen.findByText('Publish a new SP key?')
    expect(stepUpPurposes).toContain('sso_sp_key_change')
    expect(stepUpPurposes).not.toContain('console_org_sp_key_change')
  })

  it('shows an admin who may not change the key no key buttons, only the reason', () => {
    // `sp_key.change_as` is null for an admin: the server answers 403 owner_required after a step-up.
    for (const sp_key of [ready, { ...ready, next: { certificate_sha256: 'cd'.repeat(32) } }]) {
      show(config({ sp_key }), false, null)
      const panel = screen.getByTestId('sp-key-ready')
      expect(panel.textContent).toContain(Array(32).fill('AB').join(':'))
      for (const name of ['Publish a new key', 'Switch to the new key', 'Drop the new key', 'Revoke keys']) {
        expect(screen.queryByRole('button', { name })).toBeNull()
      }
      expect(panel.textContent).toContain('Only an owner can change the SP key.')
      cleanup()
    }
  })

  it('shows an owner and a platform admin every key button', () => {
    for (const actor of ['owner', 'platform_admin'] as const) {
      show(config(), false, actor)
      expect(screen.getByRole('button', { name: 'Publish a new key' })).toBeTruthy()
      expect(screen.getByRole('button', { name: 'Revoke keys' })).toBeTruthy()
      cleanup()
    }
  })

  it('revoke has its own words, and a refused switch reads in plain text', async () => {
    const { ApiError } = await import('@/lib/api')
    api.promoteSpKey.mockRejectedValue(new ApiError(409, 'The previous key is still pending.', { error: 'retired_key_pending', message: 'The previous key is still pending.' }))
    show(config({ sp_key: { ...ready, next: { certificate_sha256: 'cd'.repeat(32) } } }))
    fireEvent.click(screen.getByRole('button', { name: 'Revoke keys' }))
    expect(await screen.findByText('Revoke the SP keys?')).toBeTruthy()
    expect(document.body.textContent).toContain('IdP key')
    expect(api.revokeSpKey).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByText('Revoke the SP keys?')).toBeNull())
    fireEvent.click(screen.getByRole('button', { name: 'Switch to the new key' }))
    await screen.findByText('Switch to the new SP key?')
    fireEvent.click(screen.getAllByRole('button', { name: 'Switch to the new key' }).at(-1)!)
    await waitFor(() => expect(api.promoteSpKey).toHaveBeenCalledWith('o1', 'proof'))
    expect((await screen.findAllByText(/still kept for seven days/)).length).toBeGreaterThan(0)
  })
})
