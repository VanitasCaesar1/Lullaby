/**
 * `finish/terms`: the terms the app asks for. Reached only from a `terms_required` refusal of `POST /authorize`, never
 * from a pre-check; accepting runs the return again.
 */
import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Checkbox } from '@/components/shadcn/checkbox'
import { NoticeLink, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { useClientBranding } from '@/lib/branding'
import { StepBody, useStepText } from './shared'

export function TermsStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const appName = useClientBranding(ctx.oauth.clientId)?.name ?? ''
  const terms = ctx.data.terms
  const [accepted, setAccepted] = useState(false)
  const [error, setError] = useState('')
  if (!terms) return null

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!accepted) { setError(t('ul.tick_the_box_to_continue', "Tick the box to continue")); return }
    setError('')
    report({ type: 'submit', value: { accepted: true } })
  }

  return (
    <StepBody direction={direction}>
      <StepHeader title={t('ul.before_you_continue', "Before you continue")}>
        {t('ul.app_needs_terms', "{app} needs you to accept its terms of service and privacy policy.").replace('{app}', appName || t('ul.this_app', "This app"))}
      </StepHeader>

      <form onSubmit={submit} className="flex flex-col gap-5">
        <NoticeLink href={terms.body_url}>
          {terms.title ?? t('ul.terms_and_privacy', "Terms of service and privacy policy")}
        </NoticeLink>

        <label className="flex cursor-pointer items-start gap-3 text-body leading-5 text-[var(--lx-fg)]">
          <Checkbox checked={accepted} onCheckedChange={(v) => setAccepted(v === true)} className="mt-px size-5 rounded-md" />
          <span>{t('ul.i_have_read_and_accept_them', "I have read and accept them")}</span>
        </label>

        <ErrorMessage error={error || status.error} />

        <SubmitButton pending={status.pending} busy={t('ul.continuing', "Continuing…")}>{t('ul.continue', "Continue")}</SubmitButton>
      </form>
    </StepBody>
  )
}
