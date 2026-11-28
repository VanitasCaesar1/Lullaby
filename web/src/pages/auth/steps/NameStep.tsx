/** `sign-up/name`: an account an email or SMS code just created asks for a name once, then the sign-in carries on. */
import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { InputGroup, InputGroupInput } from '@/components/shadcn/input-group'
import { SoftField } from '@/components/soft/soft-kit'
import { StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { StepBody, useStepText } from './shared'

export function NameStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  if (!ctx.data.newAccount) return null

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const value = name.trim()
    if (!value) { setError(t('ul.enter_your_name', "Enter your name")); return }
    if (value.length > 100) { setError(t('ul.use_at_most_100_characters', "Use at most 100 characters")); return }
    setError('')
    report({ type: 'submit', value: { name: value } })
  }

  return (
    <StepBody direction={direction}>
      <StepHeader title={t('ul.what_should_we_call_you', "What should we call you?")}>
        {t('ul.your_account_is_ready_add_your', "Your account is ready. Add your name to finish.")}
      </StepHeader>
      <form onSubmit={submit} className="flex flex-col gap-5">
        <SoftField label={t('ul.your_name', "Your name")} htmlFor="new-account-name">
          <InputGroup>
            <InputGroupInput
              id="new-account-name"
              name="name"
              autoComplete="name"
              autoFocus
              maxLength={100}
              value={name}
              onChange={(e) => { setName(e.target.value); setError('') }}
            />
          </InputGroup>
        </SoftField>
        <ErrorMessage error={error || status.error} />
        <SubmitButton pending={status.pending} busy={t('ul.saving', "Saving…")}>{t('ul.continue', "Continue")}</SubmitButton>
      </form>
    </StepBody>
  )
}
