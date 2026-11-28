/**
 * `device/code`, `device/approve`, `device/connected` and `device/denied`: the page a device's code is entered on (RFC
 * 8628). The code field, then what the app asks for with Allow and Deny, then what happened. The code is looked up and
 * the answer sent by the flow.
 */
import { useEffect, useState } from 'react'
import { CheckCircle, Smartphone, XCircle } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Spinner } from '@/components/shadcn/spinner'
import { SoftField } from '@/components/soft/soft-kit'
import { IconBadge, ScopeList, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { brandText, useBrand } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import { safeUrl } from '@/lib/safeUrl'
import { scopeDescriptions } from './shared'

export function DeviceCodeStep({ ctx, report, status }: StepProps) {
  const brand = useBrand()
  // The 8 characters of the code, upper case, no dash. The field shows them as XXXX-XXXX.
  const [code, setCode] = useState((ctx.identifier ?? '').replace(/-/g, '').slice(0, 8))
  const complete = code.length === 8
  const shown = code.length > 4 ? `${code.slice(0, 4)}-${code.slice(4)}` : code
  const prefilled = !!new URLSearchParams(window.location.search).get('code')

  useEffect(() => {
    if (!complete) return
    const timer = window.setTimeout(() => document.getElementById('verify-btn')?.focus(), 100)
    return () => window.clearTimeout(timer)
    // Once, for a code the link carried.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <>
      <StepHeader title={brandText(brand, 'device.title', 'Sign in to your device')}>{brandText(brand, 'device.subtitle', 'Enter the code shown on your device')}</StepHeader>
      <form
        onSubmit={(e) => { e.preventDefault(); if (complete && !status.pending) report({ type: 'submit', value: { code: shown } }) }}
        className="flex flex-col gap-5"
      >
        <SoftField label={tr('device.device_code', "Device code")} htmlFor="device-code">
          <Input
            id="device-code"
            name="user_code"
            value={shown}
            onChange={(e) => setCode(e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8))}
            placeholder="XXXX-XXXX"
            autoComplete="off"
            autoCapitalize="characters"
            autoCorrect="off"
            spellCheck={false}
            autoFocus={!prefilled}
            className="h-12 text-center font-mono text-xl font-semibold uppercase tracking-[0.3em] placeholder:tracking-[0.3em]"
          />
        </SoftField>
        <ErrorMessage error={status.error} />
        <SubmitButton pending={status.pending} busy={tr('common.continuing', "Continuing…")} disabled={!complete} id="verify-btn">{tr('common.continue', "Continue")}</SubmitButton>
      </form>
    </>
  )
}

export function DeviceApproveStep({ ctx, report, status }: StepProps) {
  const brand = useBrand()
  const app = ctx.data.deviceApp
  const logo = safeUrl(app?.client_logo)
  return (
    <>
      {logo ? <img src={logo} alt="" className="mx-auto mb-4 size-16 rounded-2xl object-cover" /> : <IconBadge><Smartphone /></IconBadge>}
      <StepHeader title={tr('device.sign_in_to_app', "Sign in to {app}", { app: app?.client_name ?? '' })} className="mb-6">
        {app?.client_description || tr('device.app_wants_access', "This app wants to access your account")}
      </StepHeader>

      <ScopeList scopes={app?.scopes ?? []} describe={scopeDescriptions()} />

      <div className="mt-6 grid grid-cols-2 gap-3">
        <Button type="button" variant="outline" onClick={() => report({ type: 'submit', value: { action: 'deny' } })} disabled={status.pending}>
          {brandText(brand, 'consent.deny', 'Deny')}
        </Button>
        <Button type="button" onClick={() => report({ type: 'submit', value: { action: 'allow' } })} disabled={status.pending} aria-busy={status.pending || undefined}>
          {status.pending && <Spinner aria-hidden />} {brandText(brand, 'consent.allow', 'Allow')}
        </Button>
      </div>

      <ErrorMessage error={status.error} className="mt-4" />
    </>
  )
}

export function DeviceConnectedStep() {
  return (
    <div role="status">
      <IconBadge tone="positive"><CheckCircle /></IconBadge>
      <StepHeader title={tr('device.connected', "Device connected")} className="mb-0">
        {tr('device.connected_body', "You're signed in on your device. You can close this page.")}
      </StepHeader>
    </div>
  )
}

export function DeviceDeniedStep() {
  return (
    <div role="status">
      <IconBadge tone="error"><XCircle /></IconBadge>
      <StepHeader title={tr('device.denied', "Device not signed in")} className="mb-0">
        {tr('device.denied_body', "You denied the sign-in. You can close this page.")}
      </StepHeader>
    </div>
  )
}
