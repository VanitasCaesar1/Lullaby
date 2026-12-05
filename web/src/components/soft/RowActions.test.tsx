// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'

import { RowActions, STATUS_TONE_FROM_DOT, StatusText, type RowAction, type StatusTone, type TagTone } from './soft-kit'

afterEach(cleanup)

const act = (label: string, extra: Partial<RowAction> = {}): RowAction => ({ label, onSelect: () => {}, allowed: true, ...extra })

// Base UI opens its menu on a primary-button press, the way a mouse does.
function press(el: Element) {
  fireEvent.pointerDown(el, { button: 0, pointerType: 'mouse' })
  fireEvent.mouseDown(el, { button: 0 })
  fireEvent.pointerUp(el, { button: 0, pointerType: 'mouse' })
  fireEvent.mouseUp(el, { button: 0 })
  fireEvent.click(el, { button: 0 })
}

async function openMenu(name: string) {
  press(screen.getByRole('button', { name }))
}

describe('RowActions', () => {
  it('draws one named button that opens a menu of real menu items when two or more are allowed', async () => {
    render(<RowActions label="Asha Verma" actions={[act('Edit'), act('Reset password')]} />)
    expect(screen.queryByRole('menuitem')).toBeNull()
    await openMenu('Actions for Asha Verma')
    expect(await screen.findAllByRole('menuitem')).toHaveLength(2)
    expect(screen.getByRole('menuitem', { name: 'Edit' })).toBeTruthy()
    expect(screen.getByRole('menuitem', { name: 'Reset password' })).toBeTruthy()
  })

  it('keeps the actions in their order and puts the destructive one last, after a separator', async () => {
    render(
      <RowActions
        label="Asha Verma"
        actions={[act('Delete', { destructive: true }), act('Edit'), act('Suspend')]}
      />,
    )
    await openMenu('Actions for Asha Verma')
    const items = await screen.findAllByRole('menuitem')
    expect(items.map((i) => i.textContent)).toEqual(['Edit', 'Suspend', 'Delete'])
    expect(items[2].getAttribute('data-variant')).toBe('destructive')
    expect(items[0].getAttribute('data-variant')).toBe('default')
    const separators = screen.getAllByRole('separator')
    expect(separators).toHaveLength(1)
    expect(items[1].compareDocumentPosition(separators[0]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(separators[0].compareDocumentPosition(items[2]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('draws no separator when every item is destructive or none is', async () => {
    const { unmount } = render(<RowActions label="r" actions={[act('Revoke', { destructive: true }), act('Remove', { destructive: true })]} />)
    await openMenu('Actions for r')
    await screen.findAllByRole('menuitem')
    expect(screen.queryByRole('separator')).toBeNull()
    unmount()
    render(<RowActions label="r" actions={[act('A'), act('B')]} />)
    await openMenu('Actions for r')
    await screen.findAllByRole('menuitem')
    expect(screen.queryByRole('separator')).toBeNull()
  })

  it('leaves out each item the viewer may not use, and runs only a chosen one', async () => {
    const edit = vi.fn()
    const del = vi.fn()
    render(
      <RowActions
        label="Asha Verma"
        actions={[
          act('Edit', { onSelect: edit }),
          act('Suspend', { allowed: false }),
          act('Reset password'),
          act('Delete', { onSelect: del, destructive: true, allowed: false }),
        ]}
      />,
    )
    await openMenu('Actions for Asha Verma')
    const items = await screen.findAllByRole('menuitem')
    expect(items.map((i) => i.textContent)).toEqual(['Edit', 'Reset password'])
    expect(screen.queryByRole('menuitem', { name: 'Suspend' })).toBeNull()
    expect(screen.queryByRole('menuitem', { name: 'Delete' })).toBeNull()
    expect(screen.queryByRole('separator')).toBeNull()
    press(screen.getByRole('menuitem', { name: 'Edit' }))
    expect(edit).toHaveBeenCalledTimes(1)
    expect(del).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.queryByRole('menuitem')).toBeNull())
  })

  it('is a real button the keyboard can reach, and Escape closes the menu', async () => {
    render(<RowActions label="Asha Verma" actions={[act('Edit'), act('Delete', { destructive: true })]} />)
    const trigger = screen.getByRole('button', { name: 'Actions for Asha Verma' })
    trigger.focus()
    expect(document.activeElement).toBe(trigger)
    expect(trigger.getAttribute('aria-haspopup')).toBe('menu')
    fireEvent.keyDown(trigger, { key: 'Enter' })
    fireEvent.click(trigger)
    await screen.findAllByRole('menuitem')
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('menuitem')).toBeNull())
  })

  it('names a single action after its row when asked, so rows sharing a word stay apart', () => {
    render(<RowActions label="Chrome on macOS" qualifySingle actions={[act('Revoke')]} />)
    const button = screen.getByRole('button', { name: 'Revoke Chrome on macOS' })
    expect(button.textContent).toBe('Revoke')
  })

  it('draws one labelled TextAction, not a menu, when one action is allowed', async () => {
    const revoke = vi.fn()
    render(<RowActions label="Asha Verma" actions={[act('Edit', { allowed: false }), act('Revoke', { onSelect: revoke, destructive: true })]} />)
    expect(screen.queryByRole('button', { name: /Actions for/ })).toBeNull()
    const button = screen.getByRole('button', { name: 'Revoke' })
    expect(button.getAttribute('aria-haspopup')).toBeNull()
    fireEvent.click(button)
    expect(revoke).toHaveBeenCalledTimes(1)
  })

  it('draws nothing when no action is allowed', () => {
    const { container } = render(<RowActions label="Asha Verma" actions={[act('Edit', { allowed: false }), act('Delete', { allowed: false, destructive: true })]} />)
    expect(container.innerHTML).toBe('')
    const empty = render(<RowActions label="Asha Verma" actions={[]} />)
    expect(empty.container.innerHTML).toBe('')
  })
})

describe('StatusText', () => {
  const colours: Record<StatusTone, string> = {
    neutral: 'text-[var(--lx-fg-muted)]',
    danger: 'text-[var(--lx-danger-fg)]',
    warning: 'text-[var(--lx-warning-fg)]',
    success: 'text-[var(--lx-success-fg)]',
    info: 'text-[var(--lx-accent-fg)]',
  }

  it.each(Object.entries(colours))('draws the word in the %s colour, with no dot', (tone, cls) => {
    const { container } = render(<StatusText tone={tone as StatusTone}>Pending</StatusText>)
    const word = screen.getByText('Pending')
    expect(word.className).toContain(cls)
    expect(container.querySelector('[aria-hidden], svg')).toBeNull()
  })

  it('is neutral by default', () => {
    render(<StatusText>Active</StatusText>)
    expect(screen.getByText('Active').className).toContain('text-[var(--lx-fg-muted)]')
  })

  it('maps every StatusDot tone as the design lists it', () => {
    const expected: Record<TagTone, StatusTone> = { positive: 'neutral', neutral: 'neutral', warning: 'warning', error: 'danger', blue: 'info' }
    expect(STATUS_TONE_FROM_DOT).toEqual(expected)
    for (const [dot, text] of Object.entries(expected)) {
      cleanup()
      render(<StatusText tone={STATUS_TONE_FROM_DOT[dot as TagTone]}>Word</StatusText>)
      expect(screen.getByText('Word').className).toContain(colours[text])
    }
  })
})
