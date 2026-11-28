// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import { useState } from 'react'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'

import { SegmentedControl } from './soft-kit'

afterEach(cleanup)

const ITEMS = [
  { value: 'day', label: 'Day' },
  { value: 'week', label: 'Week' },
  { value: 'month', label: 'Month' },
] as const

type Range = (typeof ITEMS)[number]['value']

function Harness({ initial = 'week' as Range }: { initial?: Range }) {
  const [value, setValue] = useState<Range>(initial)
  return <SegmentedControl label="Range" items={ITEMS} value={value} onChange={setValue} />
}

const radio = (name: string) => screen.getByRole('radio', { name })
const checked = () => screen.getAllByRole('radio').filter((r) => r.getAttribute('aria-checked') === 'true').map((r) => r.textContent)

describe('SegmentedControl keyboard', () => {
  it('makes only the chosen segment tabbable', () => {
    render(<Harness />)
    expect(screen.getAllByRole('radio').map((r) => r.tabIndex)).toEqual([-1, 0, -1])
  })

  it('moves and chooses with the arrow keys, wrapping at the ends', () => {
    render(<Harness />)
    fireEvent.keyDown(radio('Week'), { key: 'ArrowRight' })
    expect(checked()).toEqual(['Month'])
    expect(document.activeElement).toBe(radio('Month'))
    expect(radio('Month').tabIndex).toBe(0)

    fireEvent.keyDown(radio('Month'), { key: 'ArrowDown' })
    expect(checked()).toEqual(['Day'])
    expect(document.activeElement).toBe(radio('Day'))

    fireEvent.keyDown(radio('Day'), { key: 'ArrowLeft' })
    expect(checked()).toEqual(['Month'])

    fireEvent.keyDown(radio('Month'), { key: 'ArrowUp' })
    expect(checked()).toEqual(['Week'])
    expect(document.activeElement).toBe(radio('Week'))
  })

  it('jumps to the first and last with Home and End', () => {
    render(<Harness />)
    fireEvent.keyDown(radio('Week'), { key: 'End' })
    expect(checked()).toEqual(['Month'])
    expect(document.activeElement).toBe(radio('Month'))
    fireEvent.keyDown(radio('Month'), { key: 'Home' })
    expect(checked()).toEqual(['Day'])
    expect(document.activeElement).toBe(radio('Day'))
  })

  it('ignores other keys', () => {
    render(<Harness />)
    fireEvent.keyDown(radio('Week'), { key: 'a' })
    expect(checked()).toEqual(['Week'])
  })

  it('lets Tab reach the first segment when none is chosen', () => {
    render(<SegmentedControl label="Range" items={ITEMS} value={'year' as Range} onChange={() => {}} />)
    expect(screen.getAllByRole('radio').map((r) => r.tabIndex)).toEqual([0, -1, -1])
  })
})
