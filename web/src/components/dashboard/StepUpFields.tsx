/**
 * "Confirm it is you" for a destructive console action: the fields a `ConfirmDialog` shows when it is given a
 * `stepUp` purpose, and the hook that turns them into a proof. The dialog calls `collect()` when the person confirms;
 * the proof goes to the action as `X-Lullaby-Step-Up` (`stepUpHeaders` in `lib/api/console.ts`).
 *
 * Methods, in the order offered: the authenticator app (a code), a passkey (the browser prompt), for a dialog that
 * allows it a backup code, and a code sent to the verified phone or email. A password is not one of them: a stolen session usually comes with it. `factor_enrol` (a new
 * passkey or authenticator app, server 39550c8) offers only the existing factors: the server refuses a code for it.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Spinner } from '@/components/shadcn/spinner'
import { SegmentedControl, SoftField } from '@/components/soft/soft-kit'
import { useAuth } from '@/lib/auth'
import { describeError } from '@/lib/errors'
import { stepUpApi, type StepUpPurpose } from '@/lib/api/console'
import { FACTOR_ONLY } from '@/lib/stepUpPurposes'

type Method = 'totp' | 'passkey' | 'backup' | 'code'

const LABELS: Record<Method, string> = { totp: 'Authenticator', passkey: 'Passkey', backup: 'Backup code', code: 'SMS or email' }

/** What the person gave: a proof to send as `X-Lullaby-Step-Up`, or (the backup-code way) the code itself to send in the body. */
export interface StepUpAnswer {
  proof?: string
  code?: string
}

export interface StepUp {
  /** The method picker and its field, to render inside the dialog. */
  fields: ReactNode
  /** The person has given what the chosen method needs. */
  ready: boolean
  /** Mint the proof (this prompts for the passkey when that is the method). Throws with a readable message. */
  collect: () => Promise<string>
  /** [`collect`], or for the backup-code way the code to send in the body instead of a proof. */
  answer: () => Promise<StepUpAnswer>
}


/** Which second factors the person has. */
export interface StepUpFactors {
  totp: boolean
  passkey: boolean
}

/**
 * `purpose` undefined means the dialog needs no proof: the hook then does nothing. `factors` overrides the signed-in
 * profile's `has_totp` / `has_passkeys` (loaded once per page load) when the page knows better, as the Security page
 * does right after adding or removing a factor.
 */
export function useStepUp(
  purpose: StepUpPurpose | undefined,
  open: boolean,
  factors?: StepUpFactors,
  /** The organization a purpose that is anchored per organization (`sso_link_remove`) is for. */
  organizationId?: string,
  /**
   * Also offer "Backup code": for a route that takes an unused backup code in its body in place of a proof
   * (`POST /2fa/backup/regenerate`). `/account/step-up` itself takes an authenticator code only, so the code is handed
   * back by `answer()` and not exchanged for a proof.
   */
  allowBackupCode = false,
): StepUp {
  const [{ user }] = useAuth()
  const hasTotp = factors ? factors.totp : user?.has_totp
  const hasPasskeys = factors ? factors.passkey : user?.has_passkeys
  const factorOnly = !!purpose && FACTOR_ONLY.has(purpose)
  const methods = useMemo<Method[]>(() => {
    const list: Method[] = []
    if (hasTotp !== false) list.push('totp')
    if (hasPasskeys !== false && typeof window !== 'undefined' && 'PublicKeyCredential' in window) list.push('passkey')
    if (allowBackupCode) list.push('backup')
    if (!factorOnly) list.push('code')
    return list
  }, [hasTotp, hasPasskeys, factorOnly, allowBackupCode])
  // With no method left (a passkey-only account in a browser without passkeys, for a factor-only purpose) nothing can
  // be minted: `ready` stays false and the fields say why.
  const preferred: Method = hasTotp && methods.includes('totp') ? 'totp' : hasPasskeys && methods.includes('passkey') ? 'passkey' : methods[0] ?? 'totp'

  const [method, setMethod] = useState<Method>(preferred)
  const [code, setCode] = useState('')
  const [requestId, setRequestId] = useState('')
  const [sentTo, setSentTo] = useState('')
  const [sending, setSending] = useState(false)
  const [sendError, setSendError] = useState('')

  // A fresh dialog, or a new purpose in the same dialog (start, then end, an impersonation), starts from the preferred
  // method with nothing typed: a code already spent on one proof does not work for the next.
  useEffect(() => {
    if (open) { setMethod(preferred); setCode(''); setRequestId(''); setSentTo(''); setSendError('') }
  }, [open, preferred, purpose])

  const send = useCallback(async () => {
    setSending(true); setSendError('')
    try {
      const res = await stepUpApi.sendCode()
      setRequestId(res.request_id); setSentTo(res.destination_hint); setCode('')
    } catch (err) {
      setSendError(describeError(err, 'Could not send the code. Try again.'))
    } finally { setSending(false) }
  }, [])

  const ready = !purpose || (methods.includes(method) && (
    method === 'passkey'
    || (method === 'totp' && code.trim().length >= 6)
    || (method === 'backup' && code.trim() !== '')
    || (method === 'code' && requestId !== '' && code.trim() !== '')
  ))

  const collect = useCallback(async (): Promise<string> => {
    if (!purpose) throw new Error('No step-up purpose.')
    if (method === 'backup') throw new Error('A backup code is sent with the request, not exchanged for a proof.')
    const proof = method === 'totp'
      ? await stepUpApi.withTotp(purpose, code, organizationId)
      : method === 'passkey'
        ? await stepUpApi.withPasskey(purpose, organizationId)
        : await stepUpApi.withCode(purpose, requestId, code)
    return proof.proof_token
  }, [purpose, method, code, requestId, organizationId])

  const answer = useCallback(
    async (): Promise<StepUpAnswer> => (method === 'backup' ? { code: code.trim() } : { proof: await collect() }),
    [method, code, collect],
  )

  const fields = !purpose ? null : (
    <div className="flex flex-col gap-3 rounded-2xl border border-[var(--lx-border)] p-3.5" data-testid="step-up">
      <p className="m-0 text-body-sm font-medium leading-5 text-[var(--lx-fg)]">Confirm it is you</p>
      {methods.length > 1 && (
        <SegmentedControl
          label="How to confirm"
          items={methods.map((m) => ({ value: m, label: LABELS[m] }))}
          value={method}
          onChange={(m) => { setMethod(m); setCode(''); setSendError('') }}
          className="self-start"
        />
      )}
      {methods.length === 0 && (
        <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
          Confirm with your passkey or authenticator app. This browser cannot use your passkey: open this page in one that can.
        </p>
      )}
      {methods.includes('totp') && method === 'totp' && (
        <SoftField label="Authenticator code" htmlFor="step-up-code" help="The 6-digit code from your authenticator app. Each code works once.">
          <Input
            id="step-up-code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={8}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\s/g, ''))}
          />
        </SoftField>
      )}
      {method === 'backup' && (
        <SoftField label="Backup code" htmlFor="step-up-backup-code" help="One of the codes you saved when you set up 2-step verification. Each code works once.">
          <Input
            id="step-up-backup-code"
            autoComplete="off"
            autoCapitalize="characters"
            maxLength={16}
            value={code}
            onChange={(e) => setCode(e.target.value.trim())}
          />
        </SoftField>
      )}
      {method === 'passkey' && (
        <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">Your browser will ask for your passkey when you confirm.</p>
      )}
      {method === 'code' && (
        <div className="flex flex-col gap-2">
          <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
            {sentTo ? `We sent a code to ${sentTo}.` : 'We send a one-time code to your verified phone, or your email when there is no phone.'}
          </p>
          <div className="flex items-end gap-2">
            <SoftField label="Code" htmlFor="step-up-code" className="flex-1">
              <Input
                id="step-up-code"
                inputMode="numeric"
                autoComplete="one-time-code"
                disabled={!requestId}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </SoftField>
            <Button type="button" variant="outline" onClick={send} disabled={sending}>
              {sending && <Spinner aria-hidden role="presentation" />}
              {sentTo ? 'Send again' : 'Send code'}
            </Button>
          </div>
          {sendError && <p role="alert" className="m-0 text-label leading-5 text-[var(--lx-danger-fg)]">{sendError}</p>}
        </div>
      )}
    </div>
  )

  return { fields, ready, collect, answer }
}
