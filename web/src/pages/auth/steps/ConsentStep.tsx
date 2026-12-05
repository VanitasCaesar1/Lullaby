/**
 * `consent/load`, `consent/ask` and `consent/error`: the app's consent screen. A spinner while the app's details load,
 * then what the app asks for with Allow and Deny (the answer is the flow's to send), or why the screen cannot be shown.
 */
import { AlertTriangle, Link2 } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Spinner } from '@/components/shadcn/spinner'
import { CardHeader } from '@/components/soft/soft-kit'
import { IconBadge, ScopeList, StepHeader, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { brandText, useBrand, useBrandOrganization } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import { scopeDescriptions } from './shared'

export function ConsentLoadStep() {
  return <div className="flex justify-center py-12"><Spinner aria-label={tr('common.loading', "Loading")} className="size-8" /></div>
}

export function ConsentErrorStep({ ctx }: StepProps) {
  return (
    <div className="text-center">
      <IconBadge tone="warning"><AlertTriangle /></IconBadge>
      <CardHeader role="alert" title={ctx.data.consentApp?.error ?? ''} className="mb-4 mt-4" />
      <TextLink href="/">{tr('consent.back_to_account', "Back to your account")}</TextLink>
    </div>
  )
}

export function ConsentAskStep({ ctx, report, status }: StepProps) {
  const brand = useBrand(new URLSearchParams(window.location.search).get('client_id') ?? ctx.oauth.clientId, useBrandOrganization())
  const app = ctx.data.consentApp
  return (
    <>
      <div className="text-center">
        <IconBadge><Link2 /></IconBadge>
      </div>
      <StepHeader title={app?.name ?? ''} className="mb-6">
        {brandText(brand, 'consent.subtitle', 'wants to access your account')}
      </StepHeader>

      <p className="m-0 mb-3 text-body-sm font-medium text-[var(--lx-fg-muted)]">{tr('consent.this_will_allow', "This app will be able to:")}</p>
      <ScopeList scopes={app?.scopes ?? []} describe={scopeDescriptions()} />

      <div className="mt-6 grid grid-cols-2 gap-3">
        <Button type="button" variant="outline" className="w-full" onClick={() => report({ type: 'submit', value: { allow: false } })} disabled={status.pending}>
          {brandText(brand, 'consent.deny', 'Deny')}
        </Button>
        <Button type="button" className="w-full" onClick={() => report({ type: 'submit', value: { allow: true } })} disabled={status.pending} aria-busy={status.pending || undefined}>
          {status.pending && <Spinner aria-hidden />} {brandText(brand, 'consent.allow', 'Allow')}
        </Button>
      </div>

      <ErrorMessage live error={status.error} className="mt-4 empty:mt-0" />

      <p className="m-0 mt-4 text-center text-label leading-5 text-[var(--lx-fg-muted)]">
        {tr('consent.revoke_anytime', "You can remove its access at any time in")}{' '}
        <TextLink href="/account/apps" className="text-label font-medium underline underline-offset-2">{tr('consent.connected_apps', "Connected apps")}</TextLink>
      </p>
    </>
  )
}
