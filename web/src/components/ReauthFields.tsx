import { useState, useEffect, useRef } from 'react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Spinner } from '@/components/shadcn/spinner'
import { SoftField } from '@/components/soft/soft-kit'
import { describeError } from '@/lib/errors'

export interface ReauthValue {
  password: string
  requestId: string
  otp: string
}

export const emptyReauth: ReauthValue = { password: '', requestId: '', otp: '' }

/** Whether `value` is enough to send: a password, or a code request and its code. */
export const reauthReady = (hasPassword: boolean, v: ReauthValue) =>
  hasPassword ? v.password.length > 0 : v.requestId !== '' && v.otp.trim() !== ''

/**
 * "Confirm it is you": the server asks for the current password of an account that has one,
 * and for a one-time code (sent to the verified phone or email) of one that has none. A stolen
 * access token alone must not be enough to change a credential.
 */
export function ReauthFields({
  hasPassword,
  sendCode,
  onChange,
  onError,
  idPrefix = 'reauth',
}: {
  hasPassword: boolean
  /** Sends a code and answers with its request id and a masked destination. */
  sendCode: () => Promise<{ requestId: string; hint: string }>
  onChange: (v: ReauthValue) => void
  /** Called with a message when sending the code fails; `''` clears it. */
  onError?: (message: string) => void
  idPrefix?: string
}) {
  const [value, setValue] = useState<ReauthValue>(emptyReauth)
  const [sending, setSending] = useState(false)
  const [sentTo, setSentTo] = useState('')
  const onChangeRef = useRef(onChange)
  onChangeRef.current = onChange
  useEffect(() => { onChangeRef.current(value) }, [value])

  const send = async () => {
    setSending(true); onError?.('')
    try {
      const res = await sendCode()
      setSentTo(res.hint)
      setValue((v) => ({ ...v, requestId: res.requestId, otp: '' }))
    } catch (err) {
      onError?.(describeError(err, 'Could not send the code. Try again.'))
    } finally { setSending(false) }
  }

  if (hasPassword) {
    return (
      <SoftField label="Current password" htmlFor={`${idPrefix}-password`}>
        <Input
          id={`${idPrefix}-password`}
          type="password"
          autoComplete="current-password"
          value={value.password}
          onChange={(e) => setValue((v) => ({ ...v, password: e.target.value }))}
        />
      </SoftField>
    )
  }
  return (
    <div className="flex flex-col gap-2">
      <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
        {sentTo ? `We sent a code to ${sentTo}.` : 'To confirm it is you, we send a one-time code to your verified phone or email.'}
      </p>
      <div className="flex items-end gap-2">
        <SoftField label="Code" htmlFor={`${idPrefix}-otp`} className="flex-1">
          <Input
            id={`${idPrefix}-otp`}
            inputMode="numeric"
            autoComplete="one-time-code"
            disabled={!value.requestId}
            value={value.otp}
            onChange={(e) => setValue((v) => ({ ...v, otp: e.target.value }))}
          />
        </SoftField>
        <Button type="button" variant="outline" onClick={send} disabled={sending}>
          {sending && <Spinner aria-hidden role="presentation" />}
          {sentTo ? 'Send again' : 'Send code'}
        </Button>
      </div>
    </div>
  )
}
