// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { AppBrandingView, DeploymentBrandingView } from '@/lib/brandEditor'

const api = vi.hoisted(() => ({
  getBranding: vi.fn(), saveBranding: vi.fn(), resetBranding: vi.fn(), getAppBranding: vi.fn(), saveAppBranding: vi.fn(),
  resetAppBranding: vi.fn(), uploadBrandAsset: vi.fn(),
}))
const clients = vi.hoisted(() => ({ list: vi.fn() }))

vi.mock('@/lib/api-helpers', async (original) => ({ ...(await original<object>()), ...api }))
vi.mock('@/lib/api', async (original) => ({ ...(await original<object>()), clientApi: clients }))
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: () => ({ ready: true, collect: async () => 'proof-1', answer: async () => ({ proof: 'proof-1' }), fields: null }),
}))

import Branding from './Branding'

beforeAll(() => {
  // jsdom has no layout: the preview's fit-to-width reads a width of 0.
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver
})
afterEach(() => { cleanup(); vi.clearAllMocks() })

const view = (over: Partial<DeploymentBrandingView> = {}): DeploymentBrandingView => ({
  settings: {},
  texts: {},
  defaults: { product_name: 'Lullaby' },
  resolved: { product_name: 'Lullaby' },
  warnings: [],
  text_keys: [{ key: 'sign_in.title', group: 'Sign in', label: 'Heading', default: 'Sign in', placeholders: ['{product}', '{app}'] }],
  fonts: [{ id: 'default', label: 'Manrope (bundled)', stack: '' }, { id: 'serif', label: 'Serif', stack: '' }],
  updated_at: null,
  ...over,
})

function renderAt(url = '/dashboard/branding') {
  clients.list.mockResolvedValue([{ client_id: 'notes', client_name: 'Notes' }])
  return render(<MemoryRouter initialEntries={[url]}><Branding /></MemoryRouter>)
}

const preview = () => screen.getByRole('img', { name: /Preview of the sign-in page/ })

describe('Branding', () => {
  it('previews every edit before anything is saved', async () => {
    api.getBranding.mockResolvedValue(view())
    renderAt()
    expect(await screen.findByText('Product name and logo')).toBeTruthy()
    expect(within(preview()).getByText('Lullaby')).toBeTruthy()

    fireEvent.change(screen.getByLabelText('Product name'), { target: { value: 'Acme' } })
    fireEvent.change(screen.getByPlaceholderText('Sign in'), { target: { value: 'Welcome to {product}' } })
    fireEvent.change(screen.getByLabelText('Primary: pick'), { target: { value: '#0b1f4d' } })
    expect(within(preview()).getByText('Acme')).toBeTruthy()
    expect(within(preview()).getByText('Welcome to Acme')).toBeTruthy()
    const frame = preview().querySelector('.sf') as HTMLElement
    expect(frame.style.getPropertyValue('--b-primary')).toBe('#0b1f4d')
    expect(api.saveBranding).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('radio', { name: 'Split' }))
    expect(frame.getAttribute('data-layout')).toBe('split')
    fireEvent.click(within(screen.getByRole('radiogroup', { name: 'Theme' })).getByRole('radio', { name: 'Dark' }))
    expect(preview().firstElementChild?.className).toContain('dark')
    fireEvent.click(screen.getByRole('radio', { name: 'Phone' }))
    expect((preview().firstElementChild as HTMLElement).style.width).toBe('390px')
  })

  it('publishes with a proof and only the fields that were set', async () => {
    api.getBranding.mockResolvedValue(view())
    api.saveBranding.mockImplementation(async (body) => view({ settings: body.settings, texts: body.texts, updated_at: '2026-11-27T05:00:00Z' }))
    renderAt()
    await screen.findByText('Product name and logo')
    const publish = screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement
    expect(publish.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Product name'), { target: { value: 'Acme' } })
    fireEvent.click(screen.getByRole('button', { name: 'Publish' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Publish' }))
    await waitFor(() => expect(api.saveBranding).toHaveBeenCalledWith({ settings: { product_name: 'Acme' }, texts: {} }, 'proof-1'))
    await waitFor(() => expect((screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(true))
  })

  it('does not ask for a proof while a field would be refused', async () => {
    api.getBranding.mockResolvedValue(view())
    renderAt()
    await screen.findByText('Product name and logo')
    fireEvent.change(screen.getByLabelText('Product name'), { target: { value: 'Acme: ID' } })
    expect(await screen.findByText('No colon: authenticator apps show the name before one')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('warns about a colour that is hard to read', async () => {
    api.getBranding.mockResolvedValue(view())
    renderAt()
    await screen.findByText('Colours')
    fireEvent.change(screen.getByLabelText('Primary: pick'), { target: { value: '#f5f5f5' } })
    expect(await screen.findByText('Hard to read')).toBeTruthy()
  })

  it('edits an app over what it inherits and can hand it back to the deployment', async () => {
    api.getBranding.mockResolvedValue(view())
    const app: AppBrandingView = {
      client_id: 'notes', app_name: 'Notes', settings: { primary_color: '#0f766e' }, resolved: {}, warnings: [], updated_at: '2026-11-27T05:00:00Z',
      inherited: { product_name: 'Lullaby', display_name: 'Notes', app_name: 'Notes', client_id: 'notes' },
    }
    api.getAppBranding.mockResolvedValue(app)
    api.resetAppBranding.mockResolvedValue({ ...app, settings: {}, updated_at: null })
    renderAt('/dashboard/branding?app=notes')
    expect(await screen.findByText('Name and logo')).toBeTruthy()
    expect(api.getAppBranding).toHaveBeenCalledWith('notes')
    expect(screen.queryByText('Sign in', { selector: 'summary' })).toBeNull()
    expect(within(preview()).getByText('Notes')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Use deployment branding/ }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove app branding' }))
    await waitFor(() => expect(api.resetAppBranding).toHaveBeenCalledWith('notes', 'proof-1'))
  })

  it('uploads a logo and uses its address', async () => {
    api.getBranding.mockResolvedValue(view())
    const url = `/branding/assets/${'a'.repeat(64)}.png`
    api.uploadBrandAsset.mockResolvedValue({ id: 'a'.repeat(64), url, content_type: 'image/png', byte_size: 68, created_at: '', in_use: false })
    renderAt()
    await screen.findByText('Product name and logo')
    const input = screen.getByRole('button', { name: 'Upload logo' }).parentElement!.querySelector('input[type=file]') as HTMLInputElement
    const file = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], 'logo.png', { type: 'image/png' })
    fireEvent.change(input, { target: { files: [file] } })
    await waitFor(() => expect(api.uploadBrandAsset).toHaveBeenCalledWith(file))
    await waitFor(() => expect(within(preview()).getAllByRole('img', { name: 'Lullaby' }).some((img) => img.getAttribute('src') === url)).toBe(true))
  })
})
