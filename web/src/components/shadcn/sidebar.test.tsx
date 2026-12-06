// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { Sidebar, SidebarInset, SidebarProvider, SidebarTrigger } from './sidebar'

beforeAll(() => {
  // A desktop window: wide enough that the sidebar is not the phone sheet.
  Object.defineProperty(window, 'innerWidth', { configurable: true, value: 1280 })
  window.matchMedia ??= ((query: string) => ({
    matches: false, media: query, onchange: null,
    addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
})

afterEach(cleanup)

function Shell({ open }: { open: boolean }) {
  return (
    <SidebarProvider defaultOpen={open}>
      <Sidebar variant="inset">
        <a href="/dashboard/users">Users</a>
      </Sidebar>
      <SidebarInset>
        <SidebarTrigger />
      </SidebarInset>
    </SidebarProvider>
  )
}

const sidebarOf = (link: HTMLElement) => link.closest('[data-slot="sidebar"]') as HTMLElement

describe('the off-canvas sidebar', () => {
  it('keeps its links reachable while it is shown', () => {
    render(<Shell open />)
    expect(sidebarOf(screen.getByText('Users')).hasAttribute('inert')).toBe(false)
  })

  it('takes its links out of Tab order while it is hidden, and gives them back when shown again', () => {
    render(<Shell open={false} />)
    const link = screen.getByText('Users')
    expect(sidebarOf(link).hasAttribute('inert')).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Toggle the sidebar' }))
    expect(sidebarOf(link).hasAttribute('inert')).toBe(false)
  })
})
