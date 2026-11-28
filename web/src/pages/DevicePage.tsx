import { useState, useEffect } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Smartphone, CheckCircle, XCircle } from 'lucide-react'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Spinner } from '@/components/shadcn/spinner'
import { SoftField } from '@/components/soft/soft-kit'
import { safeUrl } from '@/lib/safeUrl'
import { IconBadge, ScopeList, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import { authedFetch } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { brandText, useBrand } from '@/lib/branding'
import { tr } from '@/lib/i18n'
import { currentPath, signInPath } from '@/lib/returnTo'

interface DeviceStatus {
  client_name: string
  client_description?: string
  client_logo?: string
  scopes: string[]
}

/** What each scope lets the app do, in the page's language. */
function scopeDescriptions(): Record<string, string> {
  return {
    openid: tr('scope.openid', "Verify your identity"),
    profile: tr('scope.profile', "View your name and profile picture"),
    email: tr('scope.email', "View your email address"),
    phone: tr('scope.phone', "View your phone number"),
    offline_access: tr('scope.offline_access', "Stay signed in"),
  }
}

export function DevicePage() {
  const brand = useBrand()
  // The 8 characters of the code, upper case, no dash. The field shows them as XXXX-XXXX.
  const [code, setCode] = useState('')
  const [step, setStep] = useState<'input' | 'consent' | 'success' | 'denied' | 'error'>('input')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [deviceStatus, setDeviceStatus] = useState<DeviceStatus | null>(null)
  const clientLogo = safeUrl(deviceStatus?.client_logo)

  const issuer = window.location.origin

  // Approving a device needs a signed-in person. Ask for the sign-in first and come back to this
  // page with the code still in the URL, rather than after the person has typed it and lost it.
  const [auth] = useAuth()
  useEffect(() => {
    if (!auth.loading && !auth.authenticated) window.location.replace(signInPath(currentPath()))
  }, [auth.loading, auth.authenticated])

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const prefilled = params.get('code')?.replace(/-/g, '').toUpperCase() || ''
    if (prefilled) {
      const chars = prefilled.slice(0, 8)
      setCode(chars)
      if (chars.length === 8) {
        setTimeout(() => document.getElementById('verify-btn')?.focus(), 100)
      }
    }
  }, [])

  const fullCode = code
  const formattedCode = fullCode.length === 8 ? `${fullCode.slice(0, 4)}-${fullCode.slice(4)}` : fullCode
  const isComplete = fullCode.length === 8
  const shownCode = fullCode.length > 4 ? `${fullCode.slice(0, 4)}-${fullCode.slice(4)}` : fullCode

  const handleVerify = async () => {
    setLoading(true)
    setError('')
    try {
      const res = await fetch(`${issuer}/device/status?user_code=${encodeURIComponent(formattedCode)}`)
      const data = await res.json()
      if (!res.ok) {
        setError(data.error_description || data.error || tr('device.invalid_code', "Couldn't find that code. Check the code on your device and try again."))
        setLoading(false)
        return
      }
      setDeviceStatus(data)
      setStep('consent')
    } catch {
      setError(tr('common.network_error', "Couldn't reach the server. Check your connection and try again."))
    }
    setLoading(false)
  }

  const handleAuthorize = async (action: 'allow' | 'deny') => {
    setLoading(true)
    setError('')
    try {
      // authedFetch renews an expired access token once before giving up.
      const res = await authedFetch('/device/authorize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user_code: formattedCode, action }),
      })
      if (res.status === 401) {
        // The session is gone: sign in and come back with the code in the URL.
        window.location.href = signInPath(`/device?code=${encodeURIComponent(formattedCode)}`)
        return
      }
      if (res.ok) {
        setStep(action === 'allow' ? 'success' : 'denied')
      } else {
        const data = await res.json().catch(() => ({}))
        setError(data.error_description || data.error || tr('device.could_not_complete', "Couldn't connect your device. Try again."))
      }
    } catch {
      setError(tr('common.network_error', "Couldn't reach the server. Check your connection and try again."))
    }
    setLoading(false)
  }

  return (
    <SignInFrame page="device">
      {/* Step 1: Code Input */}
      {step === 'input' && (
        <>
          <StepHeader title={brandText(brand, 'device.title', 'Sign in to your device')}>{brandText(brand, 'device.subtitle', 'Enter the code shown on your device')}</StepHeader>

          <form
            onSubmit={(e) => { e.preventDefault(); if (isComplete && !loading) handleVerify() }}
            className="flex flex-col gap-5"
          >
            <SoftField label={tr('device.device_code', "Device code")} htmlFor="device-code">
              <Input
                id="device-code"
                name="user_code"
                value={shownCode}
                onChange={(e) => setCode(e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8))}
                placeholder="XXXX-XXXX"
                autoComplete="off"
                autoCapitalize="characters"
                autoCorrect="off"
                spellCheck={false}
                autoFocus={!new URLSearchParams(window.location.search).get('code')}
                className="h-12 text-center font-mono text-xl font-semibold uppercase tracking-[0.3em] placeholder:tracking-[0.3em]"
              />
            </SoftField>

            <ErrorMessage error={error} />

            <SubmitButton pending={loading} busy={tr('common.continuing', "Continuing…")} disabled={!isComplete} id="verify-btn">{tr('common.continue', "Continue")}</SubmitButton>
          </form>
        </>
      )}

      {/* Step 2: Consent */}
      {step === 'consent' && deviceStatus && (
        <>
          {clientLogo ? (
            <img src={clientLogo} alt="" className="mx-auto mb-4 size-16 rounded-2xl object-cover" />
          ) : (
            <IconBadge><Smartphone /></IconBadge>
          )}
          <StepHeader title={tr('device.sign_in_to_app', "Sign in to {app}", { app: deviceStatus.client_name })} className="mb-6">
            {deviceStatus.client_description || tr('device.app_wants_access', "This app wants to access your account")}
          </StepHeader>

          <ScopeList scopes={deviceStatus.scopes} describe={scopeDescriptions()} />

          <div className="mt-6 grid grid-cols-2 gap-3">
            <Button type="button" variant="outline" onClick={() => handleAuthorize('deny')} disabled={loading}>
              {brandText(brand, 'consent.deny', 'Deny')}
            </Button>
            <Button type="button" onClick={() => handleAuthorize('allow')} disabled={loading} aria-busy={loading || undefined}>
              {loading && <Spinner aria-hidden />} {brandText(brand, 'consent.allow', 'Allow')}
            </Button>
          </div>

          <ErrorMessage error={error} className="mt-4" />
        </>
      )}

      {/* Success */}
      {step === 'success' && (
        <div role="status">
          <IconBadge tone="positive"><CheckCircle /></IconBadge>
          <StepHeader title={tr('device.connected', "Device connected")} className="mb-0">
            {tr('device.connected_body', "You're signed in on your device. You can close this page.")}
          </StepHeader>
        </div>
      )}

      {/* Denied */}
      {step === 'denied' && (
        <div role="status">
          <IconBadge tone="error"><XCircle /></IconBadge>
          <StepHeader title={tr('device.denied', "Device not signed in")} className="mb-0">
            {tr('device.denied_body', "You denied the sign-in. You can close this page.")}
          </StepHeader>
        </div>
      )}
    </SignInFrame>
  )
}
