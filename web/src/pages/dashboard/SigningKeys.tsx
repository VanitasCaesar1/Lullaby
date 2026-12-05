import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { KeyRound, RefreshCw } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Textarea } from '@/components/shadcn/textarea'
import { EmptyState, Notice, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { ConfirmDialog, Field, FormDialog, ListSkeleton, type MintProof } from '@/components/dashboard/shared'
import { adminErrorText, getSigningKeys, revokeSigningKey, rotateSigningKey } from '@/lib/api-helpers'
import { isOwnerRole } from '@/lib/consoleRoles'
import { useAuth } from '@/lib/auth'
import {
  ageWarning, keyRows, MAX_REASON_CHARS, REVOKE_PURPOSE, revokeBlock, revokeConsequence, revokeRequest, ROTATE_PURPOSE,
  rotateBlock, type SigningKeyRow, type SigningKeysResponse,
} from '@/lib/signingKeys'

/**
 * Signing keys: the keys that sign every Lullaby token. Rotating publishes a new key now and it signs
 * 30 minutes later; revoking wipes one at once. Both are Owner-only and ask for a step-up proof. Only state and
 * age are shown, never key material. The rules (what blocks a button, what a revoke sends) are in `lib/signingKeys.ts`.
 */
export default function SigningKeys() {
  const [auth] = useAuth()
  const isOwner = isOwnerRole(auth.user?.role)
  const [data, setData] = useState<SigningKeysResponse | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [confirmRotate, setConfirmRotate] = useState(false)
  const [revoking, setRevoking] = useState<SigningKeyRow | null>(null)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [dialogError, setDialogError] = useState<string | null>(null)

  const load = useCallback(() => {
    getSigningKeys()
      .then((d) => { setData(d); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])
  useEffect(() => { load() }, [load])

  const rotate = async (proof?: string) => {
    setBusy(true); setDialogError(null)
    try {
      const made = await rotateSigningKey(proof)
      setConfirmRotate(false)
      setNotice(`New key ${made.kid} is published. It starts signing in about 30 minutes.`)
      load()
    } catch (err) {
      setDialogError(adminErrorText(err))
    } finally { setBusy(false) }
  }

  const revoke = async (mintProof: MintProof) => {
    if (!revoking) return
    const request = revokeRequest(revoking, reason)
    if (!request.ok) { setDialogError(request.error); return }
    setBusy(true); setDialogError(null)
    try {
      const proof = await mintProof()
      const done = await revokeSigningKey(revoking.kid, request.body, proof)
      setRevoking(null)
      setReason('')
      setNotice(
        done.activated
          ? `Key ${done.revoked} is revoked. ${done.activated} signs now${done.replacement_generated ? ' (a new key, made at once)' : ''}.`
          : `Key ${done.revoked} is revoked.`,
      )
      load()
    } catch (err) {
      setDialogError(adminErrorText(err))
    } finally { setBusy(false) }
  }

  const blockedRotate = data ? rotateBlock(data, isOwner) : null
  const header = (
    <SoftPageHeader
      title="Signing keys"
      subtitle="The keys that sign every Lullaby token. Only state and age are shown, never the keys."
      actions={data ? (
        <Button onClick={() => { setDialogError(null); setConfirmRotate(true) }} disabled={!!blockedRotate} title={blockedRotate ?? undefined}>
          <RefreshCw /> Rotate key
        </Button>
      ) : undefined}
    />
  )

  if (loadError) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <ErrorMessage error={`Couldn't load the signing keys: ${loadError}`} />
      </SoftPage>
    )
  }
  if (!data) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <ListSkeleton rows={3} label="Loading signing keys" />
      </SoftPage>
    )
  }

  const warning = ageWarning(data)
  const rows = keyRows(data)
  return (
    <SoftPage className="soft-skin">
      {header}

      {notice && <Notice tone="positive">{notice}</Notice>}
      {warning && <Notice tone="warning" title="Rotate the signing key">{warning.text}</Notice>}
      {blockedRotate && <Notice tone="info">{blockedRotate}</Notice>}
      {!data.revoke_enabled && data.rotation_available && (
        <Notice tone="info" title="Revoking is off here">
          Revoking a key isn't enabled on this deployment yet. A verifier that never drops a key it has seen would keep trusting it, so the server refuses.
        </Notice>
      )}

      <SoftSection title="Keys" footnote="A new key is published 30 minutes before it signs, so every verifier has it. A retired key keeps verifying until its tokens have expired, then it's wiped.">
        {rows.length === 0 ? (
          <EmptyState compact title="No signing keys are stored">This process signs with the key it was started with.</EmptyState>
        ) : (
          <SoftList>
            {rows.map((row, i) => {
              const key = data.keys[i]
              const block = revokeBlock(data, key, isOwner)
              return (
                <SoftListRow
                  key={row.kid}
                  className="min-h-14"
                  leading={<KeyRound />}
                  title={<code className="font-mono text-body-sm">{row.kid}</code>}
                  subtitle={`${row.detail} · ${row.ageDays} ${row.ageDays === 1 ? 'day' : 'days'} old`}
                  trailing={(
                    <span className="flex items-center gap-2">
                      <TintTag tone={row.tag.tone}>{row.tag.label}</TintTag>
                      {row.revocable && (
                        <Button
                          variant="outline"
                          disabled={!!block}
                          title={block ?? undefined}
                          aria-label={`Revoke key ${row.kid}`}
                          onClick={() => { setDialogError(null); setReason(''); setRevoking(key) }}
                        >
                          Revoke
                        </Button>
                      )}
                    </span>
                  )}
                />
              )
            })}
          </SoftList>
        )}
      </SoftSection>

      <ConfirmDialog
        isOpen={confirmRotate}
        title="Rotate the signing key"
        confirmLabel="Rotate"
        stepUp={ROTATE_PURPOSE}
        danger={false}
        pending={busy}
        error={dialogError}
        onConfirm={rotate}
        onCancel={() => setConfirmRotate(false)}
      >
        <p>A new key is made and published now. It starts signing in about 30 minutes, when every verifier has fetched it. The current key then keeps verifying until its tokens have expired.</p>
        <p>The action is recorded in the audit log.</p>
      </ConfirmDialog>

      <FormDialog
        open={!!revoking}
        title={revoking ? `Revoke key ${revoking.kid}` : 'Revoke key'}
        formId="revoke-signing-key"
        submitLabel="Revoke key"
        busy={busy}
        error={dialogError}
        stepUp={REVOKE_PURPOSE}
        onSubmit={revoke}
        onClose={() => { if (!busy) setRevoking(null) }}
      >
        {revoking && (
          <>
            <Notice tone="warning">{revokeConsequence(data, revoking)}</Notice>
            <Field label="Reason" hint={`Kept in the audit log. Up to ${MAX_REASON_CHARS} characters.`}>
              <Textarea aria-label="Reason" maxLength={MAX_REASON_CHARS} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} required />
            </Field>
          </>
        )}
      </FormDialog>
    </SoftPage>
  )
}
