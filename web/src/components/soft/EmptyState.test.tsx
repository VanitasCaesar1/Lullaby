// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'

import { EmptyState } from './soft-kit'

afterEach(cleanup)

// One moon per view: every console and account page already has the sky panel's, and the hosted frame has none, so an
// empty state is words and at most one action (docs/designs/night-design-system.md, Components note 1).
describe('EmptyState', () => {
  it('draws no moon, no picture and no decoration', () => {
    const { container } = render(<EmptyState title="No sessions yet" action={<button type="button">Refresh</button>}>Sessions appear here.</EmptyState>)
    expect(container.querySelector('svg, img, canvas, circle, picture')).toBeNull()
    expect(container.querySelector('[aria-hidden]')).toBeNull()
    expect(container.querySelector('[data-moon], [data-lx-part="moon"]')).toBeNull()
  })

  it('is a title, one line and one action, with the title in the display face', () => {
    render(<EmptyState title="No sessions yet" action={<button type="button">Refresh</button>}>Sessions appear here.</EmptyState>)
    expect(screen.getByText('No sessions yet').className).toContain('font-display')
    expect(screen.getByText('Sessions appear here.')).toBeTruthy()
    expect(screen.getAllByRole('button')).toHaveLength(1)
  })

  it('keeps the compact title in the sans', () => {
    render(<EmptyState compact title="Nothing here" />)
    expect(screen.getByText('Nothing here').className).not.toContain('font-display')
  })
})
