import { useState } from 'react'
import { mergeApi, type MergeRequest, type MergeResult } from '@/lib/api'
import { describeError } from '@/lib/errors'
import { ConfirmDialog } from '@/components/dashboard/shared'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { GitMerge, ArrowRight, CheckCircle2 } from 'lucide-react'
import { CardHeader, Notice, SoftCard, SoftField, SoftPage, SoftPageHeader, SoftSection, Tray } from '@/components/soft/soft-kit'
import { Busy, Feedback } from './_parts/Feedback'

type Step = 'identify' | 'confirm' | 'done'

export function AccountMerge() {
  const [step, setStep] = useState<Step>('identify')
  const [targetId, setTargetId] = useState('')
  const [mergeReq, setMergeReq] = useState<MergeRequest | null>(null)
  const [code, setCode] = useState('')
  const [mergeResult, setMergeResult] = useState<MergeResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  // The account being merged in, once the form is valid: the person then confirms it is them (step-up) before the
  // server sends the other account its code.
  const [proofFor, setProofFor] = useState<{ identifier: string; type: 'phone' | 'email' } | null>(null)
  const [proofError, setProofError] = useState<string | null>(null)

  const handleInitiate = (e: React.FormEvent) => {
    e.preventDefault()
    const val = targetId.trim()
    if (!val) { setError('Enter the email or phone of the account to merge'); return }
    const type = val.includes('@') ? 'email' : 'phone'
    if (type === 'phone' && !/^\+\d{10,15}$/.test(val.replace(/[\s-]/g, ''))) {
      setError('Enter an email, or a phone number with country code (e.g. +919876543210)'); return
    }
    setError(''); setProofError(null)
    setProofFor({ identifier: type === 'phone' ? val.replace(/[\s-]/g, '') : val, type })
  }

  const startMerge = async (proof?: string) => {
    if (!proofFor) return
    setLoading(true); setProofError(null)
    try {
      const res = await mergeApi.initiate(proofFor.identifier, proofFor.type, proof)
      setMergeReq(res)
      setProofFor(null)
      setStep('confirm')
    } catch (err) {
      setProofError(describeError(err, 'Could not start the merge.'))
    } finally { setLoading(false) }
  }

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!mergeReq) return
    if (code.length < 6) { setError('Enter the 6-digit verification code'); return }
    setLoading(true); setError('')
    try {
      setMergeResult(await mergeApi.confirm(mergeReq.merge_id, code))
      setStep('done')
    } catch (err) {
      setError(describeError(err, 'The merge did not complete.'))
      setCode('')
    } finally { setLoading(false) }
  }

  return (
    <SoftPage>
      <SoftPageHeader title="Merge accounts" subtitle="Combine two Treato ID accounts into one" />

      <Notice tone="warning" title="This action cannot be undone">
        Merging moves the other account's login methods into this one and deactivates the other account. We send a code to that account's verified email or phone to prove it is yours.
      </Notice>

      {step === 'identify' && (
        <SoftSection title="Step 1">
          <Tray>
            <SoftCard className="flex flex-col gap-5 p-5">
              <CardHeader title="Identify the other account" subtitle="Enter the email or phone number of the account you want to merge into this one" />
              <form onSubmit={handleInitiate} className="flex flex-col gap-4">
                <SoftField label="Account to merge" htmlFor="merge-target">
                  <Input
                    id="merge-target"
                    type="text"
                    placeholder="Email or phone number (e.g. +919876543210)"
                    value={targetId}
                    onChange={(e) => { setTargetId(e.target.value); setError('') }}
                    autoFocus
                    aria-label="Account to merge"
                  />
                </SoftField>
                <Feedback error={error} />
                <div className="flex justify-end">
                  <Button type="submit">
                    <ArrowRight /> Continue
                  </Button>
                </div>
              </form>
            </SoftCard>
          </Tray>
        </SoftSection>
      )}

      {step === 'confirm' && mergeReq && (
        <SoftSection title="Step 2">
          <Tray>
            <SoftCard className="flex flex-col gap-5 p-5">
              <CardHeader
                title="Verify & confirm"
                subtitle={mergeReq.code_channel === 'sms'
                  ? "We sent a code to the other account's verified phone. Enter it to complete the merge."
                  : "We sent a code to the other account's verified email. Enter it to complete the merge."}
              />
              <p className="m-0 rounded-2xl bg-[var(--soft-tray)] p-4 text-[14px] leading-5">
                {mergeReq.credentials_to_move === 1
                  ? '1 login method'
                  : `${mergeReq.credentials_to_move} login methods`} will move from the other account to this one.
              </p>
              <form onSubmit={handleConfirm} className="flex flex-col gap-4">
                <SoftField label="6-digit code for the other account" htmlFor="merge-code">
                  <Input
                    id="merge-code"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    autoFocus
                    className="text-center text-xl tracking-[0.4em]"
                    value={code}
                    onChange={(e) => { setCode(e.target.value.replace(/\D/g, '').slice(0, 6)); setError('') }}
                  />
                </SoftField>
                <Feedback error={error} />
                <div className="flex items-center justify-between gap-3">
                  <Button type="button" variant="ghost" onClick={() => { setStep('identify'); setCode(''); setError('') }}>
                    ← Back
                  </Button>
                  <Button type="submit" variant="destructive" disabled={loading || code.length < 6}>
                    {loading ? <><Busy on /> Merging...</> : <><GitMerge /> Merge accounts</>}
                  </Button>
                </div>
              </form>
            </SoftCard>
          </Tray>
        </SoftSection>
      )}

      {step === 'done' && (
        <Tray>
          <SoftCard className="flex flex-col items-center gap-2 px-6 py-8 text-center">
            <span aria-hidden className="mb-2 grid size-14 place-items-center rounded-full bg-[var(--c-positive-surface)] text-[var(--c-positive)]">
              <CheckCircle2 size={28} />
            </span>
            <h2 className="m-0 text-[18px] font-semibold">Accounts merged</h2>
            <p className="m-0 max-w-sm text-[14px] leading-5 text-[var(--soft-muted)]">
              {mergeResult ? `${mergeResult.credentials_moved} login method${mergeResult.credentials_moved === 1 ? '' : 's'} moved to this account.` : 'The login methods were moved to this account.'}
              {mergeResult?.donor_deactivated ? ' The other account is deactivated.' : ''}
            </p>
            <Button className="mt-4" onClick={() => window.location.href = '/account/credentials'}>
              View login methods
            </Button>
          </SoftCard>
        </Tray>
      )}
      <ConfirmDialog
        isOpen={!!proofFor}
        title="Confirm it is you"
        confirmLabel="Send code"
        danger={false}
        stepUp="account_merge"
        pending={loading}
        error={proofError}
        onConfirm={(proof) => { void startMerge(proof) }}
        onCancel={() => { if (!loading) { setProofFor(null); setProofError(null) } }}
      >
        <p>
          Merging moves the other account's login methods onto this one. Confirm it is you first, then we send a code
          to the other account's verified email or phone.
        </p>
      </ConfirmDialog>
    </SoftPage>
  )
}
