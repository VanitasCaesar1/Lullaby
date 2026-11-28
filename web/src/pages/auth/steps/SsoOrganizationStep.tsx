/** `sign-in/sso-organization`: the person types their organization's identifier. */
import { useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Input } from '@/components/shadcn/input'
import { SoftField } from '@/components/soft/soft-kit'
import { BackButton, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { StepBody, useStepText } from './shared'

export function SsoOrganizationStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const [slug, setSlug] = useState('')
  const [error, setError] = useState('')

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const value = slug.trim().toLowerCase()
    if (!value) { setError(t('ul.enter_your_organization_identifier', "Enter your organization identifier")); return }
    setError('')
    report({ type: 'submit', value: { slug: value } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={t('ul.sign_in_with_sso', "Sign in with SSO")}>{t('ul.enter_your_organization_s_identifier', "Enter your organization's identifier")}</StepHeader>

      <form onSubmit={submit} className="flex flex-col gap-5">
        <SoftField label={t('ul.organization_identifier', "Organization identifier")} htmlFor="sso-slug">
          <Input
            id="sso-slug"
            name="sso-slug"
            type="text"
            placeholder={t('ul.organization_slug_e_g_acme_corp', "Organization slug, like acme-corp")}
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            autoComplete="organization"
            autoFocus
          />
        </SoftField>

        <ErrorMessage error={error || status.error} />

        <SubmitButton pending={status.pending}>{t('ul.continue_with_sso', "Continue with SSO")}</SubmitButton>
      </form>

      <p className="m-0 mt-4 text-center text-label text-[var(--lx-fg-muted)]">
        {t('ul.don_t_know_your_org_slug', "Don't know your organization's slug? Ask your IT administrator.")}
      </p>
    </StepBody>
  )
}
