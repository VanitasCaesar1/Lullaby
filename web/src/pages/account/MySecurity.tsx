import { useState, useEffect, useCallback, type FormEvent } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { mfaApi, authApi, ssoLinksApi, type SsoLinkRow } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { describeError, errorCode } from '@/lib/errors'
import { STEP_UP_REQUIRED } from '@/lib/api/console'
import { ConfirmDialog } from '@/components/dashboard/shared'
import { formatAttestationForServer, parsePublicKeyCreationOptions } from '@/lib/webauthn'
import { Link, useSearchParams } from 'react-router'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Smartphone, Key, Fingerprint, Plus, Trash2, Copy, Check, RefreshCw, Lock, Building2 } from 'lucide-react'
import { Card, EmptyState, ListSkeleton, Notice, SoftField, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag, Tray } from '@/components/soft/soft-kit'

// GET /2fa/passkeys answers { passkeys: [{ id, name, created_at, last_used_at }] } with Unix
// seconds; `platform` is shown when the server sends it. Older builds returned a bare array
// with ISO dates, so both shapes are read.
interface PasskeyRow {
  id: string
  name: string
  createdAt: Date | null
  lastUsedAt: Date | null
  platform: string | null
}

function toDate(v: unknown): Date | null {
  if (v == null || v === '') return null
  const d = new Date(typeof v === 'number' ? v * 1000 : String(v))
  return Number.isNaN(d.getTime()) ? null : d
}

const PLATFORM_LABEL: Record<string, string> = {
  ios: 'iOS', macos: 'macOS', android: 'Android', windows: 'Windows', linux: 'Linux', web: 'Web',
}

function normalizePasskeys(raw: unknown): PasskeyRow[] {
  const list: any[] = Array.isArray(raw) ? raw : Array.isArray((raw as any)?.passkeys) ? (raw as any).passkeys : []
  return list.map((k) => ({
    id: String(k.id),
    name: k.name || 'Passkey',
    createdAt: toDate(k.created_at),
    lastUsedAt: toDate(k.last_used_at ?? k.last_used),
    platform: k.platform ? (PLATFORM_LABEL[String(k.platform).toLowerCase()] ?? String(k.platform)) : null,
  }))
}

/** Which new factor is waiting for its `factor_enrol` proof. */
type Enrol = 'totp' | 'passkey'

/** The server refused for want of a step-up proof (`403 step_up_required`). */
const needsProof = (err: unknown) => errorCode(err) === STEP_UP_REQUIRED

export function MySecurity() {
  const [{ user, isAdmin }] = useAuth()
  const [params] = useSearchParams()
  const [loading, setLoading] = useState(true)
  // Turning the authenticator off needs a current code (or a backup code).
  const [showTotpDisable, setShowTotpDisable] = useState(false)
  const [disableCode, setDisableCode] = useState('')
  const [disabling, setDisabling] = useState(false)
  const [disableError, setDisableError] = useState('')
  const [totpEnabled, setTotpEnabled] = useState(false)
  const [passkeys, setPasskeys] = useState<PasskeyRow[]>([])
  const [backupCount, setBackupCount] = useState(0)
  // The organizations whose sign-in is linked to this account, and the link being removed (needs a proof).
  const [ssoLinks, setSsoLinks] = useState<SsoLinkRow[]>([])
  const [removeLink, setRemoveLink] = useState<SsoLinkRow | null>(null)
  // Replacing the backup codes and removing a passkey each need a step-up proof (`mfa_change`, `passkey_change`).
  const [confirmRegenerate, setConfirmRegenerate] = useState(false)
  const [removePasskey, setRemovePasskey] = useState<PasskeyRow | null>(null)

  // TOTP setup state
  const [showTotpSetup, setShowTotpSetup] = useState(false)
  const [totpQrDataUrl, setTotpQrDataUrl] = useState('')
  const [totpSecret, setTotpSecret] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [setupLoading, setSetupLoading] = useState(false)
  const [secretCopied, setSecretCopied] = useState(false)

  // Backup codes state
  const [showBackupCodes, setShowBackupCodes] = useState(false)
  const [backupCodes, setBackupCodes] = useState<string[]>([])
  const [codesCopied, setCodesCopied] = useState(false)

  // Password change state
  const [currentPw, setCurrentPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [pwSaving, setPwSaving] = useState(false)
  const [pwError, setPwError] = useState('')
  const [pwSuccess, setPwSuccess] = useState('')

  // Global feedback
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  // A new passkey or app on an account that already has one needs a `factor_enrol` proof minted with an existing one
  // (server 39550c8). The confirm dialog asks for it; the proof goes with the start call as X-Lullaby-Step-Up.
  const [enrolProof, setEnrolProof] = useState<Enrol | null>(null)
  // A passkey registration the server started (proof spent) whose browser prompt did not open: the prompt needs a
  // fresh click after the proof's own passkey prompt, so a button offers it.
  const [pendingPasskey, setPendingPasskey] = useState<any>(null)
  const hasFactor = totpEnabled || passkeys.length > 0

  const loadData = useCallback(async () => {
    try {
      const [totp, keys, backup, links] = await Promise.all([
        mfaApi.totpStatus(),
        mfaApi.passkeys().catch(() => []),
        mfaApi.backupCount().catch(() => ({ count: 0 })),
        ssoLinksApi.list().catch(() => [] as SsoLinkRow[]),
      ])
      setTotpEnabled(totp.enabled)
      setPasskeys(normalizePasskeys(keys))
      setBackupCount(backup.count)
      setSsoLinks(links)
    } catch (err) { setError(describeError(err, 'Could not load your security settings.')) }
    finally { setLoading(false) }
  }, [])

  useEffect(() => { loadData() }, [loadData])

  // ── TOTP Setup ────────────────────────────────────────────────────

  /** `proof`: the `factor_enrol` proof, needed when the account already has a passkey (the app is off here). */
  const startTotpSetup = async (proof?: string) => {
    setError(''); setSuccess('')
    if (!proof && hasFactor) { setEnrolProof('totp'); return }
    setSetupLoading(true)
    try {
      const res = await mfaApi.totpSetup(undefined, proof)
      setTotpSecret(res.secret)
      // Generate QR code image from otpauth:// URI
      // The library's default is black on white, which every authenticator app reads in light and dark.
      const QRCode = (await import('qrcode')).default
      const dataUrl = await QRCode.toDataURL(res.qr_uri, { width: 200, margin: 2 })
      setTotpQrDataUrl(dataUrl)
      setTotpCode('')
      setShowTotpSetup(true)
    } catch (err: any) {
      // The page did not know of a factor (added in another tab): ask for the proof now.
      if (!proof && needsProof(err)) setEnrolProof('totp')
      else setError(describeError(err, 'Could not start the authenticator setup. Try again.'))
    } finally {
      setSetupLoading(false)
    }
  }

  const enableTotp = async () => {
    if (totpCode.length < 6) return
    setSetupLoading(true)
    setError('')
    try {
      const res = await mfaApi.totpEnable(totpCode)
      setTotpEnabled(true)
      setShowTotpSetup(false)
      setTotpCode('')

      // Show backup codes that were generated on enable
      if (res.backup_codes && res.backup_codes.length > 0) {
        setBackupCodes(res.backup_codes)
        setBackupCount(res.backup_codes.length)
        setShowBackupCodes(true)
      } else {
        setSuccess('Authenticator app enabled')
      }
    } catch (err: any) {
      setError(err.message || 'Invalid code. Try again.')
      setTotpCode('')
    } finally {
      setSetupLoading(false)
    }
  }

  const disableTotp = async (e?: FormEvent) => {
    e?.preventDefault()
    const code = disableCode.replace(/\s+/g, '')
    if (!code) { setDisableError('Enter a code from your authenticator app, or a backup code.'); return }
    setDisabling(true); setDisableError('')
    try {
      await mfaApi.totpDisable(code)
      setTotpEnabled(false)
      setShowTotpDisable(false)
      setDisableCode('')
      setSuccess('Authenticator app turned off')
    } catch (err: any) {
      setDisableError(describeError(err, 'That code did not work. Try again.'))
    } finally { setDisabling(false) }
  }

  const copySecret = () => {
    navigator.clipboard.writeText(totpSecret)
    setSecretCopied(true)
    setTimeout(() => setSecretCopied(false), 2000)
  }

  // ── Passkeys ──────────────────────────────────────────────────────

  /** `proof`: the `factor_enrol` proof, needed when the account already has a passkey or the app. */
  const registerPasskey = async (proof?: string) => {
    setError(''); setSuccess(''); setPendingPasskey(null)
    let startRes: any
    try {
      if (!window.PublicKeyCredential) { setError('Passkeys not supported in this browser'); return }
      const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
      if (!available) { setError('No platform authenticator available'); return }
      if (!proof && hasFactor) { setEnrolProof('passkey'); return }
      startRes = await mfaApi.passkeyRegisterStart(proof)
    } catch (err) {
      if (!proof && needsProof(err)) setEnrolProof('passkey')
      else setError(describeError(err, 'Could not start adding a passkey. Try again.'))
      return
    }
    try {
      await createPasskey(startRes)
    } catch (err: any) {
      // After a proof the browser may refuse a second prompt without a new click: offer one. The registration the
      // server started stays valid for a few minutes, so no second proof is needed.
      if (err?.name === 'NotAllowedError') { if (proof) setPendingPasskey(startRes); return }
      setError(describeError(err, 'Failed to register passkey'))
    }
  }

  /**
   * The browser's create prompt for a registration the server started, then finish it. The options and the answer go
   * through lib/webauthn (webauthn-rs's `{ publicKey }` wrapper, base64url), as the sign-in page does.
   */
  const createPasskey = async (startRes: any) => {
    const publicKey = parsePublicKeyCreationOptions(startRes.challenge ?? startRes)
    const credential = await navigator.credentials.create({ publicKey }) as PublicKeyCredential | null
    if (!credential) return
    await mfaApi.passkeyRegisterFinish({
      session_id: startRes.session_id,
      name: `${navigator.platform} — ${new Date().toLocaleDateString()}`,
      credential: formatAttestationForServer(credential),
    })
    setPendingPasskey(null)
    setSuccess('Passkey registered')
    loadData()
  }

  /** The "Create the passkey" button of a registration whose prompt did not open after the proof. */
  const resumePasskey = async () => {
    const startRes = pendingPasskey
    if (!startRes) return
    setError(''); setSuccess('')
    try {
      await createPasskey(startRes)
    } catch (err: any) {
      if (err?.name === 'NotAllowedError') return
      setPendingPasskey(null)
      setError(describeError(err, 'Failed to register passkey'))
    }
  }

  /** Remove a passkey. `proof`: the `passkey_change` proof the confirm dialog minted. */
  const deletePasskey = async (id: string, proof: string) => {
    setError(''); setSuccess('')
    try {
      await mfaApi.deletePasskey(id, proof)
      setPasskeys(p => p.filter(k => k.id !== id))
      setSuccess('Passkey removed')
    } catch (err) { setError(describeError(err, 'Could not remove the passkey.')) }
  }

  // ── Organization sign-in ──────────────────────────────────────────

  /** End the link between this account and an organization's sign-in. `proof`: the `sso_link_remove` proof. */
  const removeSsoLink = async (link: SsoLinkRow, proof: string) => {
    setError(''); setSuccess('')
    try {
      await ssoLinksApi.remove(link.organization_id, proof)
      setSsoLinks((all) => all.filter((l) => l.organization_id !== link.organization_id))
      setSuccess(`Your account is no longer linked to ${link.organization_name}`)
    } catch (err) { setError(describeError(err, 'Could not remove the link.')) }
  }

  // ── Backup Codes ──────────────────────────────────────────────────

  /** Replace the backup codes. `proof`: the `mfa_change` proof the confirm dialog minted; or `code`, an unused backup code the person typed instead. */
  const regenerateBackup = async (proof?: string, code?: string) => {
    setError(''); setSuccess('')
    try {
      const res = await mfaApi.regenerateBackup(proof, code)
      setBackupCodes(res.codes)
      setBackupCount(res.codes.length)
      setCodesCopied(false)
      setShowBackupCodes(true)
    } catch (err) { setError(describeError(err, 'Could not make new backup codes.')) }
  }

  const copyBackupCodes = () => {
    navigator.clipboard.writeText(backupCodes.join('\n'))
    setCodesCopied(true)
    setTimeout(() => setCodesCopied(false), 2000)
  }

  // ── Password Change ───────────────────────────────────────────────

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault()
    setPwError(''); setPwSuccess('')
    if (!currentPw) { setPwError('Enter your current password'); return }
    if (newPw.length < 8) { setPwError('New password must be at least 8 characters'); return }
    if (newPw !== confirmPw) { setPwError('Passwords do not match'); return }
    setPwSaving(true)
    try {
      await authApi.changePassword(currentPw, newPw)
      setPwSuccess('Password changed')
      setCurrentPw(''); setNewPw(''); setConfirmPw('')
    } catch (err) { setPwError(describeError(err, 'Could not change your password.')) }
    finally { setPwSaving(false) }
  }

  // ── Render ────────────────────────────────────────────────────────

  const openDisable = () => { setDisableCode(''); setDisableError(''); setShowTotpDisable(true) }
  const rowButton = 'shrink-0'

  return (
    <SoftPage>
      <SoftPageHeader title="Security" subtitle="Manage your 2-step verification methods" />
      {isAdmin && params.get('mfa') === 'required' && (
        <Notice tone="warning" title="Set up 2-step verification to open the console">
          Administrators need an authenticator app or a passkey. Add one below; the console opens as soon as it is on.
        </Notice>
      )}

      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={showTotpSetup ? '' : error} />
      {pendingPasskey && (
        <Notice
          title="Create your passkey"
          action={<Button size="sm" variant="outline" onClick={resumePasskey}><Fingerprint /> Create passkey</Button>}
        >
          You confirmed it is you. Your browser needs one more click to open the passkey prompt.
        </Notice>
      )}

      {loading ? <ListSkeleton rows={4} /> : (
        <>
          <SoftSection
            title="2-step verification"
            footnote="A second step after your password or code keeps your account yours even if someone learns the first."
          >
            <Tray>
              <SoftList>
                <SoftListRow
                  leading={<Smartphone />}
                  title="Authenticator app"
                  subtitle="Google Authenticator, Authy, etc."
                  trailing={totpEnabled ? (
                    <span className="flex items-center gap-2">
                      <TintTag tone="positive">On</TintTag>
                      <Button variant="destructive" size="sm" className={rowButton} onClick={openDisable}>Turn off</Button>
                    </span>
                  ) : (
                    <Button variant="outline" size="sm" className={rowButton} onClick={() => startTotpSetup()} disabled={setupLoading} loading={setupLoading}>
                      <Plus /> Set up
                    </Button>
                  )}
                />
                <SoftListRow
                  leading={<Key />}
                  title="Backup codes"
                  subtitle={`${backupCount} codes remaining`}
                  trailing={
                    <Button variant="outline" size="sm" className={rowButton} onClick={() => setConfirmRegenerate(true)}>
                      <RefreshCw /> Regenerate
                    </Button>
                  }
                />
              </SoftList>
            </Tray>
          </SoftSection>

          <SoftSection
            title="Passkeys"
            action={<Button variant="outline" size="sm" onClick={() => registerPasskey()}><Plus /> Add passkey</Button>}
            footnote="Sign in with your fingerprint, face or a hardware key. Biometric data never leaves your device."
          >
            {passkeys.length > 0 ? (
              <Tray>
                <SoftList>
                  {passkeys.map((pk) => (
                    <SoftListRow
                      key={pk.id}
                      leading={<Fingerprint />}
                      title={pk.name}
                      subtitle={`${pk.platform ? `${pk.platform} · ` : ''}Added ${pk.createdAt ? pk.createdAt.toLocaleDateString() : 'unknown'} · ${pk.lastUsedAt ? `Last used ${pk.lastUsedAt.toLocaleDateString()}` : 'Never used'}`}
                      trailing={
                        <Button variant="ghost" size="icon-sm" onClick={() => setRemovePasskey(pk)} aria-label="Remove passkey" className="text-[var(--lx-fg-muted)] hover:text-[var(--lx-danger-fg)]">
                          <Trash2 />
                        </Button>
                      }
                    />
                  ))}
                </SoftList>
              </Tray>
            ) : (
              <EmptyState title="No passkeys registered" className="py-6" />
            )}
          </SoftSection>

          {ssoLinks.length > 0 && (
            <SoftSection
              title="Organization sign-in"
              footnote="These organizations sign you in to this account through their identity provider. Removing a link means the next sign-in through that organization asks you to confirm the account again."
            >
              <Tray>
                <SoftList>
                  {ssoLinks.map((link) => (
                    <SoftListRow
                      key={link.organization_id}
                      leading={<Building2 />}
                      title={link.organization_name}
                      subtitle={`Linked ${new Date(link.linked_at).toLocaleDateString()}`}
                      trailing={
                        <Button variant="outline" size="sm" className={rowButton} onClick={() => setRemoveLink(link)}>
                          Remove link
                        </Button>
                      }
                    />
                  ))}
                </SoftList>
              </Tray>
            </SoftSection>
          )}

          <SoftSection
            title="Password"
            footnote={user?.password_set === false ? undefined : 'At least 8 characters.'}
          >
            <Tray>
              <Card className="p-5">
                {user?.password_set === false ? (
                  <div className="flex items-center gap-3">
                    <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)]"><Lock size={18} /></span>
                    <p className="m-0 min-w-0 flex-1 text-body-sm leading-5 text-[var(--lx-fg-muted)]">You sign in with codes; no password is set</p>
                    <Link to="/account/phone-password" className="shrink-0 text-body-sm font-semibold text-[var(--lx-accent-fg)] hover:underline">Set a password</Link>
                  </div>
                ) : (
                  <form onSubmit={handlePasswordChange} className="flex flex-col gap-4">
                    <SoftField label="Current password" htmlFor="pw-current">
                      <Input id="pw-current" type="password" value={currentPw} onChange={(e) => setCurrentPw(e.target.value)} autoComplete="current-password" aria-label="Current password" />
                    </SoftField>
                    <SoftField label="New password" htmlFor="pw-new">
                      <Input id="pw-new" type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} autoComplete="new-password" aria-label="New password" />
                    </SoftField>
                    <SoftField label="Confirm new password" htmlFor="pw-confirm">
                      <Input id="pw-confirm" type="password" value={confirmPw} onChange={(e) => setConfirmPw(e.target.value)} autoComplete="new-password" aria-label="Confirm new password" />
                    </SoftField>
                    <ErrorMessage error={pwError} />
                    <div aria-live="polite" className="empty:absolute">{pwSuccess && <Notice tone="positive">{pwSuccess}</Notice>}</div>
                    <div className="flex justify-end">
                      <Button type="submit" disabled={pwSaving} loading={pwSaving}>
                        {pwSaving ? 'Saving…' : 'Change password'}
                      </Button>
                    </div>
                  </form>
                )}
              </Card>
            </Tray>
          </SoftSection>
        </>
      )}

      {/* Set up the authenticator: scan, then verify a code. */}
      <Dialog open={showTotpSetup} onOpenChange={setShowTotpSetup}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="text-title-sm font-semibold leading-6">Set up authenticator</DialogTitle>
            <DialogDescription>Scan this QR code with your authenticator app, then enter the 6-digit code to verify.</DialogDescription>
          </DialogHeader>
          <form
            id="totp-setup"
            onSubmit={(e) => { e.preventDefault(); void enableTotp() }}
            className="flex flex-col gap-4"
          >
            {totpQrDataUrl && (
              <div className="flex justify-center">
                <img src={totpQrDataUrl} alt="Scan this QR code with your authenticator app" className="size-48 rounded-2xl" />
              </div>
            )}
            {totpSecret && (
              <div className="flex flex-col gap-1.5">
                <p className="m-0 text-label text-[var(--lx-fg-muted)]">Can't scan? Enter this key manually:</p>
                <div className="flex items-center gap-2 rounded-2xl bg-[var(--lx-bg-subtle)] p-3">
                  <code className="min-w-0 flex-1 break-all font-mono text-label">{totpSecret}</code>
                  <Button type="button" variant="ghost" size="icon-sm" onClick={copySecret} aria-label="Copy secret" className="shrink-0">
                    {secretCopied ? <Check /> : <Copy />}
                  </Button>
                </div>
              </div>
            )}
            <SoftField label="6-digit code from your authenticator app" htmlFor="totp-setup-code">
              <Input
                id="totp-setup-code"
                aria-label="6-digit code from your authenticator app"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                autoFocus
                className="text-center text-xl tracking-[0.4em]"
                value={totpCode}
                onChange={(e) => { setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6)); setError('') }}
              />
            </SoftField>
            <ErrorMessage error={error} />
          </form>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setShowTotpSetup(false)}>Cancel</Button>
            <Button type="submit" form="totp-setup" disabled={setupLoading || totpCode.length < 6} loading={setupLoading}>
              {setupLoading ? 'Verifying…' : 'Verify & Enable'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Turn off the authenticator: needs a current code or a backup code. */}
      <Dialog open={showTotpDisable} onOpenChange={(o) => { if (!disabling) setShowTotpDisable(o) }}>
        <DialogContent showCloseButton={false}>
          <DialogHeader>
            <DialogTitle className="text-title-sm font-semibold leading-6">Turn off the authenticator app?</DialogTitle>
            <DialogDescription>Enter the current 6-digit code from the app, or one of your backup codes, to confirm it is you.</DialogDescription>
          </DialogHeader>
          <form id="totp-disable" onSubmit={disableTotp}>
            <SoftField label="Code" htmlFor="totp-disable-code" error={disableError ? <span id="totp-disable-error">{disableError}</span> : undefined}>
              <Input
                id="totp-disable-code"
                autoFocus
                autoComplete="one-time-code"
                inputMode="text"
                value={disableCode}
                onChange={(e) => { setDisableCode(e.target.value); setDisableError('') }}
                aria-describedby={disableError ? 'totp-disable-error' : undefined}
              />
            </SoftField>
          </form>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setShowTotpDisable(false)} disabled={disabling}>Cancel</Button>
            <Button type="submit" form="totp-disable" variant="destructive" disabled={disabling} loading={disabling}>Turn off</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Backup codes: shown once, and only closed by the button. */}
      <Dialog open={showBackupCodes} onOpenChange={() => undefined}>
        <DialogContent className="sm:max-w-md" showCloseButton={false}>
          <DialogHeader>
            <DialogTitle className="text-title-sm font-semibold leading-6">Save your backup codes</DialogTitle>
          </DialogHeader>
          <Notice tone="warning">Save these codes in a safe place. Each code can only be used once. You won't be able to see them again.</Notice>
          <div className="grid grid-cols-2 gap-2">
            {backupCodes.map((code, i) => (
              <div key={i} className="rounded-xl bg-[var(--lx-bg-subtle)] px-3 py-2.5 text-center font-mono text-body-sm tracking-wider">
                {code}
              </div>
            ))}
          </div>
          <DialogFooter>
            <Button variant="secondary" onClick={copyBackupCodes}>
              {codesCopied ? <><Check /> Copied</> : <><Copy /> Copy all</>}
            </Button>
            <Button onClick={() => { setShowBackupCodes(false); setSuccess('2-step verification enabled. Backup codes saved.') }}>
              I've saved these codes
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {/* A new factor on an account that already has one: confirm with that one first (factor_enrol). */}
      <ConfirmDialog
        isOpen={enrolProof !== null}
        title={enrolProof === 'totp' ? 'Set up an authenticator app' : 'Add a passkey'}
        confirmLabel="Continue"
        danger={false}
        stepUp="factor_enrol"
        stepUpFactors={{ totp: totpEnabled, passkey: passkeys.length > 0 }}
        onCancel={() => setEnrolProof(null)}
        onConfirm={(proof) => {
          const next = enrolProof
          setEnrolProof(null)
          if (next === 'totp') void startTotpSetup(proof)
          else if (next === 'passkey') void registerPasskey(proof)
        }}
      >
        <p>Your account already has a passkey or an authenticator app. Confirm it is you with it before you add another.</p>
      </ConfirmDialog>
      {/* New backup codes end the old ones: confirm with the app, a passkey or an unused backup code first (mfa_change). */}
      <ConfirmDialog
        isOpen={confirmRegenerate}
        title="Regenerate backup codes?"
        confirmLabel="Regenerate"
        stepUp="mfa_change"
        stepUpBackupCode
        stepUpFactors={{ totp: totpEnabled, passkey: passkeys.length > 0 }}
        onCancel={() => setConfirmRegenerate(false)}
        onConfirm={(proof, backupCode) => {
          setConfirmRegenerate(false)
          if (proof || backupCode) void regenerateBackup(proof, backupCode)
        }}
      >
        <p>This will invalidate all existing backup codes. Confirm it is you first.</p>
      </ConfirmDialog>
      {/* Removing a passkey: confirm with a passkey, the app or a code first (passkey_change). */}
      <ConfirmDialog
        isOpen={removePasskey !== null}
        title="Remove this passkey?"
        confirmLabel="Remove"
        stepUp="passkey_change"
        stepUpFactors={{ totp: totpEnabled, passkey: passkeys.length > 0 }}
        onCancel={() => setRemovePasskey(null)}
        onConfirm={(proof) => {
          const key = removePasskey
          setRemovePasskey(null)
          if (key && proof) void deletePasskey(key.id, proof)
        }}
      >
        <p>You will no longer be able to sign in with {removePasskey?.name ?? 'it'}. Confirm it is you first.</p>
      </ConfirmDialog>
      {/* Ending an organization's link: confirm with a passkey or app that is anchored for that organization. */}
      <ConfirmDialog
        isOpen={removeLink !== null}
        title="Remove the link?"
        confirmLabel="Remove link"
        stepUp="sso_link_remove"
        stepUpFactors={{ totp: totpEnabled, passkey: passkeys.length > 0 }}
        stepUpOrganizationId={removeLink?.organization_id}
        onCancel={() => setRemoveLink(null)}
        onConfirm={(proof) => {
          const link = removeLink
          setRemoveLink(null)
          if (link && proof) void removeSsoLink(link, proof)
        }}
      >
        <p>
          Your account will no longer be signed in through {removeLink?.organization_name}. Sessions you opened through it end.
          Confirm with your passkey or authenticator app.
        </p>
      </ConfirmDialog>
    </SoftPage>
  )
}
