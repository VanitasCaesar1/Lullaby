import { useRef } from 'react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import type { FlowHandle } from '@/flows/useFlow'
import type { StepDefinition } from '@/flows/types'

/**
 * The sign-in frame around the running flow's current step (docs/designs/flows-and-contracts.md §1.4): the page id is
 * the running flow's (`data-lx-page`), the step id goes on the card (`data-lx-step`). A step with no screen (it only
 * makes a call, such as the end of a sign-in) leaves the last screen up with its button busy, instead of an empty card.
 */
export function FlowFrame({ handle }: { handle: FlowHandle }) {
  const last = useRef<StepDefinition['component']>(undefined)
  if (handle.step.component) last.current = handle.step.component
  const Screen = handle.step.component ?? last.current
  return (
    <SignInFrame page={handle.page} step={handle.step.id} size={handle.step.wide ? 'wide' : 'default'}>
      {Screen ? <Screen {...handle.props} /> : null}
    </SignInFrame>
  )
}
