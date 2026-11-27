import { useEffect, useState, type FormEvent } from 'react'
import { Download } from 'lucide-react'
import { accountApi, deletionApi, type DeletionChallenge, type DeletionMethods } from '@/lib/api'
import { describeError } from '@/lib/errors'
import { useProductName } from '@/lib/product'
import { Button } from '@/components/shadcn/button'
import { CardHeader, Notice, SoftCard, SoftPage, SoftPageHeader, SoftSection, SoftSkeleton, Tray } from '@/components/soft/soft-kit'
import { OtpField, PasswordField } from '@/pages/auth/signin-parts'
import { Busy, Feedback } from './_parts/Feedback'

/**
 * Export, and deleting one's own account: the person proves it is them (their password, or a code sent to their
 * verified phone or email: GET /v1/security/deletion-methods), which gives a single-use proof, then DELETE /account
 * with it erases the account at once. The last step keeps an explicit confirmation: it cannot be undone.
 */
export function DeleteAccount() {
  const product = useProductName()
  const [exporting, setExporting] = useState(false)
  const [error, setError] = useState('')

  const handleExport = async () => {
    setExporting(true); setError('')
    try {
      const data = await accountApi.exportData()
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `account-export-${new Date().toISOString().slice(0, 10)}.json`
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) { setError(describeError(err, 'Could not prepare your export.')) }
    finally { setExporting(false) }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Delete account" />

      <SoftSection title="Export" footnote="Includes your profile, login history, active sessions and connected apps.">
        <Tray>
          <SoftCard className="flex flex-col gap-4 p-5">
            <CardHeader title="Export your data" />
            <div>
              <Button onClick={handleExport} disabled={exporting}>
                <Busy on={exporting} />{!exporting && <Download />} Download (JSON)
              </Button>
            </div>
          </SoftCard>
        </Tray>
      </SoftSection>

      <Feedback error={error} />

      <SoftSection title="Delete">
        <Tray>
          <SoftCard className="flex flex-col gap-4 p-5">
            <CardHeader title={`Delete your ${product} account`} />
            <DeleteFlow />
          </SoftCard>
        </Tray>
      </SoftSection>
    </SoftPage>
  )
}

type Phase =
  | { at: 'loading' }
  | { at: 'choose'; methods: DeletionMethods }
  | { at: 'code'; challenge: DeletionChallenge }
  | { at: 'confirm'; proof: string }
  | { at: 'deleted' }

function DeleteFlow() {
  const [phase, setPhase] = useState<Phase>({ at: 'loading' })
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let live = true
    deletionApi.methods()
      .then((methods) => live && setPhase({ at: 'choose', methods }))
      .catch((err) => live && setError(describeError(err, 'Could not load the ways to confirm. Reload the page.')))
    return () => { live = false }
  }, [])

  const run = async (work: () => Promise<void>, fallback: string) => {
    setPending(true); setError('')
    try { await work() } catch (err) { setError(describeError(err, fallback)) } finally { setPending(false) }
  }

  const withPassword = (e: FormEvent) => {
    e.preventDefault()
    if (!password) { setError('Enter your password.'); return }
    void run(async () => {
      const proof = await deletionApi.password(password)
      setPassword('')
      setPhase({ at: 'confirm', proof: proof.proof_token })
    }, 'That password did not work.')
  }

  const sendCode = (channel: 'sms' | 'email') =>
    run(async () => {
      setCode('')
      setPhase({ at: 'code', challenge: await deletionApi.sendCode(channel) })
    }, 'Could not send a code. Try again.')

  const verify = (challenge: DeletionChallenge, value: string) => {
    if (value.length !== 6) return
    void run(async () => {
      const proof = await deletionApi.verifyCode(challenge.challenge_id, value)
      setPhase({ at: 'confirm', proof: proof.proof_token })
    }, 'That code did not match.')
  }

  const erase = (proof: string) =>
    run(async () => {
      await deletionApi.deleteAccount(proof)
      setPhase({ at: 'deleted' })
      window.setTimeout(() => window.location.replace('/universal-login'), 2500)
    }, 'Your account was not deleted. Try again.')

  const errorNote = error ? <Notice tone="error">{error}</Notice> : null

  if (phase.at === 'loading') {
    return error ? errorNote : <div aria-busy="true" className="flex flex-col gap-3"><SoftSkeleton className="h-5 w-2/3 rounded-lg" /><SoftSkeleton className="h-11 rounded-2xl" /></div>
  }

  if (phase.at === 'deleted') {
    return <Notice tone="positive" title="Your account is deleted">You are signed out everywhere.</Notice>
  }

  if (phase.at === 'confirm') {
    return (
      <div className="flex flex-col gap-4">
        <Notice tone="warning" title="This cannot be undone">
          Your account, its sign-in methods and your memberships are erased now, and every device is signed out.
        </Notice>
        {errorNote}
        <div>
          <Button variant="destructive" onClick={() => void erase(phase.proof)} disabled={pending}>
            <Busy on={pending} /> Delete my account
          </Button>
        </div>
      </div>
    )
  }

  if (phase.at === 'code') {
    const { challenge } = phase
    return (
      <form onSubmit={(e) => { e.preventDefault(); verify(challenge, code) }} className="flex flex-col gap-4">
        <p className="m-0 text-body-sm leading-6 text-[var(--lx-fg-muted)]">We sent a code to {challenge.destination_hint}.</p>
        <OtpField value={code} onChange={setCode} onComplete={(c) => verify(challenge, c)} autoFocus />
        {errorNote}
        <div className="flex flex-wrap gap-3">
          <Button type="submit" disabled={pending || code.length !== 6}><Busy on={pending} /> Continue</Button>
          <Button type="button" variant="ghost" disabled={pending} onClick={() => void sendCode(challenge.channel)}>Send a new code</Button>
        </div>
      </form>
    )
  }

  const { methods } = phase
  const anyCode = methods.sms_hint || methods.email_hint
  if (!methods.password && !anyCode) {
    return <p className="m-0 text-body-sm leading-6 text-[var(--lx-fg-muted)]">Add a verified email address or phone number, or set a password, to confirm that it is you.</p>
  }
  return (
    <div className="flex flex-col gap-4">
      <p className="m-0 text-body-sm leading-6 text-[var(--lx-fg-muted)]">Confirm that it is you first. Download your data above if you want a copy.</p>
      {methods.password ? (
        <form onSubmit={withPassword} className="flex flex-col gap-3">
          <PasswordField label="Password" value={password} onChange={setPassword} autoComplete="current-password" />
          <div><Button type="submit" variant="outline" disabled={pending}><Busy on={pending} /> Confirm with password</Button></div>
        </form>
      ) : null}
      {anyCode ? (
        <div className="flex flex-wrap gap-3">
          {methods.email_hint ? (
            <Button variant="outline" disabled={pending} onClick={() => void sendCode('email')}>Email a code to {methods.email_hint}</Button>
          ) : null}
          {methods.sms_hint ? (
            <Button variant="outline" disabled={pending} onClick={() => void sendCode('sms')}>Text a code to {methods.sms_hint}</Button>
          ) : null}
        </div>
      ) : null}
      {errorNote}
    </div>
  )
}
