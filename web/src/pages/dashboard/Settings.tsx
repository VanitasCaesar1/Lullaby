import { useEffect, useMemo, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Checkbox } from '@/components/shadcn/checkbox'
import { Input } from '@/components/shadcn/input'
import { Card, EmptyState, Skeleton, SoftPage, SoftPageHeader, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { adminApi, type RetentionPolicyView, type RetentionSchedule } from '@/lib/api'
import { fmt } from '@/lib/utils'
import { Save, RotateCcw } from 'lucide-react'
import {
  adminErrorText, getSignInExperience, putSignInExperience,
  type BreachCheckMode, type MfaPolicy, type SignInExperienceRow, type SignInMethodRow,
} from '@/lib/api-helpers'
import { ConfirmDialog, Field, NumberField, SelectField, ToggleRow } from '@/components/dashboard/shared'

// ── Sign-in experience ──────────────────────────────────────────────

type SectionKey = 'methods' | 'sign_up' | 'social' | 'mfa' | 'adaptive' | 'stale_phone' | 'passkey' | 'password' | 'captcha'

const SOCIAL = [
  { id: 'microsoft', label: 'Microsoft' },
]
const MFA_FACTORS = [
  { id: 'totp', label: 'Authenticator app (TOTP)' },
  { id: 'webauthn', label: 'Passkey or security key' },
  { id: 'backup_code', label: 'Backup codes' },
]
const MFA_POLICIES: { id: MfaPolicy; label: string }[] = [
  { id: 'no_prompt', label: 'Never prompt' },
  { id: 'prompt_only_at_sign_in', label: 'Prompt at sign-in' },
  { id: 'prompt_at_sign_in_and_sign_up', label: 'Prompt at sign-in and sign-up' },
  { id: 'mandatory', label: 'Mandatory' },
]
const BREACH_MODES: { id: BreachCheckMode; label: string }[] = [
  { id: 'enforce', label: 'Enforce: reject breached passwords' },
  { id: 'warn', label: 'Warn: accept, but warn the user' },
  { id: 'off', label: 'Off: don\'t check' },
]
const IDENTIFIER_LABEL: Record<string, string> = { phone: 'Phone number', email: 'Email address', username: 'Username' }

/** Which card a server validation message belongs to (messages are written for the admin). */
function sectionForError(msg: string): SectionKey | null {
  const m = msg.toLowerCase()
  if (m.includes('captcha') || m.includes('turnstile')) return 'captcha'
  if (m.includes('password minimum') || m.includes('password maximum') || m.startsWith('password')) return 'password'
  if (m.includes('inactivity')) return 'adaptive'
  if (m.includes('stale phone')) return 'stale_phone'
  if (m.includes('mfa') || m.includes('factor')) return 'mfa'
  if (m.includes('social')) return 'social'
  if (m.includes('sign-up')) return 'sign_up'
  if (m.includes('sign-in') || m.includes('magic link') || m.includes('password-primary') || m.includes('verification code')) return 'methods'
  return null
}

function SectionCard({ title, description, error, children }: { title: string; description?: string; error?: string | null; children: React.ReactNode }) {
  return (
    <SoftSection title={title} footnote={description}>
      <Card className="flex flex-col gap-3">
        <div className="flex flex-col [&>*+*]:border-t [&>*+*]:border-[var(--lx-border)]">{children}</div>
        <ErrorMessage error={error} />
      </Card>
    </SoftSection>
  )
}

/** A recessed block inside a card: one identifier's sign-in options. */
function Inset({ children }: { children: React.ReactNode }) {
  return <div className="rounded-2xl bg-[var(--lx-bg-subtle)] px-3.5 py-1">{children}</div>
}

function CheckRow({ label, checked, onChange }: { label: string; checked: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className="flex min-h-11 cursor-pointer items-center gap-2.5 text-body">
      <Checkbox checked={checked} onCheckedChange={onChange} />
      {label}
    </label>
  )
}

function SignInExperienceSection() {
  const [saved, setSaved] = useState<SignInExperienceRow | null>(null)
  const [exp, setExp] = useState<SignInExperienceRow | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [justSaved, setJustSaved] = useState(false)
  // Saving needs a `console_sign_in_experience_change` proof: Save opens the confirmation that asks for it.
  const [confirming, setConfirming] = useState(false)

  useEffect(() => {
    getSignInExperience()
      .then((row) => { setSaved(row); setExp(row) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])

  const dirty = useMemo(() => !!exp && !!saved && JSON.stringify(exp) !== JSON.stringify(saved), [exp, saved])

  if (loadError) return <ErrorMessage error={`Couldn't load the sign-in experience: ${loadError}`} />
  if (!exp) return <div role="status" aria-busy="true" aria-label="Loading the sign-in experience"><Skeleton className="h-64" /></div>

  const edit = (fn: (draft: SignInExperienceRow) => SignInExperienceRow) => {
    setExp((cur) => (cur ? fn(structuredClone(cur)) : cur))
    setJustSaved(false)
  }

  const method = (id: string) => exp.sign_in.find((m) => m.identifier === id)
  const patchMethod = (id: string, patch: Partial<SignInMethodRow> | null) =>
    edit((d) => {
      if (patch === null) {
        d.sign_in = d.sign_in.filter((m) => m.identifier !== id)
      } else if (d.sign_in.some((m) => m.identifier === id)) {
        d.sign_in = d.sign_in.map((m) => (m.identifier === id ? { ...m, ...patch } : m))
      } else {
        d.sign_in.push({ identifier: id, verification_code: true, password: false, is_password_primary: false, magic_link: false, ...patch })
      }
      return d
    })
  const toggleIn = (list: string[], id: string, on: boolean) => (on ? (list.includes(id) ? list : [...list, id]) : list.filter((x) => x !== id))

  const save = async (proof?: string) => {
    setSaving(true)
    setSaveError(null)
    try {
      const body = structuredClone(exp)
      if (body.captcha.provider !== 'turnstile') delete body.captcha.site_key
      const stored = await putSignInExperience(body, proof)
      setSaved(stored)
      setExp(stored)
      setJustSaved(true)
    } catch (err) {
      // The refusal shows next to the section it names (or under the save bar); the proof is spent either way.
      setSaveError(adminErrorText(err))
    } finally {
      setSaving(false)
      setConfirming(false)
    }
  }

  const errSection = saveError ? sectionForError(saveError) : null
  const errFor = (k: SectionKey) => (errSection === k ? saveError : null)
  const identifiers = ['phone', 'email', ...exp.sign_in.map((m) => m.identifier).filter((i) => i !== 'phone' && i !== 'email')]
  const signUpIdentifiers = ['phone', 'email', ...exp.sign_up.identifiers.filter((i) => i !== 'phone' && i !== 'email')]
  const pp = exp.password_policy
  const adaptive = exp.mfa.adaptive
  const inactivityOn = adaptive.inactivity_days !== undefined
  // Unset or null both mean off (the server answers null).
  const staleOn = exp.stale_phone_days != null

  return (
    <div className="flex flex-col gap-7">
      <div>
        <h2 className="m-0 text-title font-semibold leading-7">Sign-in experience</h2>
        <p className="m-0 mt-1 text-body-sm leading-5 text-[var(--lx-fg-muted)]">Saving sends the whole configuration and applies within about 30 seconds.</p>
      </div>

      <SectionCard title="Sign-in methods" description="Which ways of signing in each identifier offers." error={errFor('methods')}>
        <div className="grid grid-cols-1 gap-3 py-2 md:grid-cols-2">
          {identifiers.map((id) => {
            const m = method(id)
            return (
              <Inset key={id}>
                <ToggleRow label={IDENTIFIER_LABEL[id] ?? id} hint={m ? undefined : 'Not offered'} checked={!!m} onChange={(on) => patchMethod(id, on ? {} : null)} />
                {m && (
                  <div className="border-t border-[var(--lx-border)]">
                    <ToggleRow label="One-time code" checked={m.verification_code} onChange={(v) => patchMethod(id, { verification_code: v })} />
                    <ToggleRow label="Password" checked={m.password} onChange={(v) => patchMethod(id, v ? { password: true } : { password: false, is_password_primary: false })} />
                    <ToggleRow label="Ask for password first" checked={m.is_password_primary} disabled={!m.password} onChange={(v) => patchMethod(id, { is_password_primary: v })} />
                    {id === 'email' && (
                      <ToggleRow label="Email me a link" hint="Magic link sent to the address" checked={m.magic_link} onChange={(v) => patchMethod(id, { magic_link: v })} />
                    )}
                  </div>
                )}
              </Inset>
            )
          })}
        </div>
      </SectionCard>

      <SectionCard title="Sign-up" description="Which identifiers can create an account." error={errFor('sign_up')}>
        <div className="flex flex-wrap gap-x-6 gap-y-0 py-1">
          {signUpIdentifiers.map((id) => (
            <CheckRow key={id} label={IDENTIFIER_LABEL[id] ?? id} checked={exp.sign_up.identifiers.includes(id)} onChange={(on) => edit((d) => { d.sign_up.identifiers = toggleIn(d.sign_up.identifiers, id, on); return d })} />
          ))}
        </div>
        <ToggleRow label="Ask for a password while signing up" checked={exp.sign_up.password} onChange={(v) => edit((d) => { d.sign_up.password = v; return d })} />
        <ToggleRow label="Verify the identifier first" hint="The account is usable only after the code or link is confirmed" checked={exp.sign_up.verify} onChange={(v) => edit((d) => { d.sign_up.verify = v; return d })} />
      </SectionCard>

      <SectionCard title="Social sign-in" description="Providers shown on the sign-in page. Microsoft needs a provider with the id microsoft under Providers. Google and Apple are retired." error={errFor('social')}>
        {SOCIAL.map((p) => (
          <ToggleRow key={p.id} label={p.label} checked={exp.social.includes(p.id)} onChange={(on) => edit((d) => { d.social = toggleIn(d.social, p.id, on); return d })} />
        ))}
      </SectionCard>

      <SectionCard title="Passkeys" error={errFor('passkey')}>
        <ToggleRow label="Sign in with a passkey" hint="Shows the passkey option and autofill on the sign-in page" checked={exp.passkey_sign_in} onChange={(v) => edit((d) => { d.passkey_sign_in = v; return d })} />
        <SelectField
          label="Sign in with SSO button"
          value={exp.show_sso_button === true ? 'always' : exp.show_sso_button === false ? 'never' : 'auto'}
          options={[
            { id: 'auto', label: 'Automatic: when an organization has single sign-on' },
            { id: 'always', label: 'Always' },
            { id: 'never', label: 'Never' },
          ]}
          hint="Whether the sign-in page offers to sign in through an organization's identity provider."
          onChange={(v) => edit((d) => { d.show_sso_button = v === 'always' ? true : v === 'never' ? false : null; return d })}
        />
      </SectionCard>

      <SectionCard title="Multi-factor authentication" description="Which second factors users can enrol, and when sign-in asks for one." error={errFor('mfa')}>
        <div className="flex flex-wrap gap-x-6 gap-y-0 py-1">
          {MFA_FACTORS.map((f) => (
            <CheckRow key={f.id} label={f.label} checked={exp.mfa.factors.includes(f.id)} onChange={(on) => edit((d) => { d.mfa.factors = toggleIn(d.mfa.factors, f.id, on); return d })} />
          ))}
        </div>
        <div className="pt-3">
          <SelectField<MfaPolicy> label="Policy" value={exp.mfa.policy} options={MFA_POLICIES} onChange={(v) => edit((d) => { d.mfa.policy = v; return d })} hint="Mandatory needs at least one factor. A single organization can also require MFA on the Organizations page." className="max-w-sm" />
        </div>
      </SectionCard>

      <SectionCard title="Adaptive MFA" description="Ask for the second factor when a sign-in looks unusual, even on a trusted device. Applies to users who have a factor; for everyone else it only sends the sign-in alert. Off when the policy is Never prompt. Country checks need a GeoIP database on the server; without one they never trigger." error={errFor('adaptive')}>
        <ToggleRow label="New country" hint="Signing in from a country with no sign-in by this user in the last 90 days" checked={adaptive.new_country} onChange={(v) => edit((d) => { d.mfa.adaptive.new_country = v; return d })} />
        <ToggleRow label="Untrusted device" hint="The app sent a device fingerprint that isn't a trusted device" checked={adaptive.untrusted_device} onChange={(v) => edit((d) => { d.mfa.adaptive.untrusted_device = v; return d })} />
        <ToggleRow label="Long inactivity" hint="The last successful sign-in is older than the number of days below" checked={inactivityOn} onChange={(on) => edit((d) => { if (on) d.mfa.adaptive.inactivity_days = 30; else delete d.mfa.adaptive.inactivity_days; return d })} />
        {inactivityOn && (
          <div className="py-3">
            <NumberField label="Inactive for (days)" min={1} max={365} value={adaptive.inactivity_days ?? 30} onChange={(n) => edit((d) => { d.mfa.adaptive.inactivity_days = n; return d })} hint="1 to 365" className="max-w-[10rem]" />
          </div>
        )}
        <ToggleRow label="Impossible travel" hint="The last sign-in, within the past hour, came from a different country" checked={adaptive.geo_velocity} onChange={(v) => edit((d) => { d.mfa.adaptive.geo_velocity = v; return d })} />
      </SectionCard>

      <SectionCard title="Unused phone numbers" description="Carriers give inactive numbers to new people. A number nobody has signed in with for this long can't open its account with a code alone: the sign-in, the SMS password reset and recovery by phone ask for another way in. Signing in with it again, or staying signed in, keeps a number in use." error={errFor('stale_phone')}>
        <ToggleRow label="Refuse codes to long-unused numbers" hint="Accounts with an authenticator app keep their own step" checked={staleOn} onChange={(on) => edit((d) => { d.stale_phone_days = on ? 180 : null; return d })} />
        {staleOn && (
          <div className="py-3">
            <NumberField label="Unused for (days)" min={30} max={730} value={exp.stale_phone_days ?? 180} onChange={(n) => edit((d) => { d.stale_phone_days = n; return d })} hint="30 to 730" className="max-w-[10rem]" />
          </div>
        )}
      </SectionCard>

      <SectionCard title="Password policy" description="Applies to every new or changed password." error={errFor('password')}>
        <div className="grid grid-cols-2 gap-4 pb-4 sm:grid-cols-3">
          <NumberField label="Minimum length" min={8} value={pp.min_length} onChange={(n) => edit((d) => { d.password_policy.min_length = n; return d })} />
          <NumberField label="Maximum length" min={8} max={1024} value={pp.max_length} onChange={(n) => edit((d) => { d.password_policy.max_length = n; return d })} />
          <NumberField label="History (passwords)" min={0} value={pp.password_history_count} onChange={(n) => edit((d) => { d.password_policy.password_history_count = n; return d })} hint="0 = off" />
          <NumberField label="Expiry (days)" min={0} value={pp.max_age_days} onChange={(n) => edit((d) => { d.password_policy.max_age_days = n; return d })} hint="0 = never" />
          <NumberField label="Warn before expiry (days)" min={0} value={pp.expiry_warning_days} onChange={(n) => edit((d) => { d.password_policy.expiry_warning_days = n; return d })} hint="0 = no warning" />
        </div>
        <ToggleRow label="Require uppercase letter" checked={pp.require_uppercase} onChange={(v) => edit((d) => { d.password_policy.require_uppercase = v; return d })} />
        <ToggleRow label="Require lowercase letter" checked={pp.require_lowercase} onChange={(v) => edit((d) => { d.password_policy.require_lowercase = v; return d })} />
        <ToggleRow label="Require digit" checked={pp.require_digit} onChange={(v) => edit((d) => { d.password_policy.require_digit = v; return d })} />
        <ToggleRow label="Require special character" checked={pp.require_special} onChange={(v) => edit((d) => { d.password_policy.require_special = v; return d })} />
        <div className="pt-4">
          <SelectField<BreachCheckMode> label="Breached-password check" value={pp.breach_check_mode} options={BREACH_MODES} className="max-w-md"
            onChange={(v) => edit((d) => { d.password_policy.breach_check_mode = v; d.password_policy.reject_breached = v !== 'off'; return d })} hint="Checked against known breaches without sending the password (k-anonymity)." />
        </div>
      </SectionCard>

      <SectionCard title="Bot protection" description="Captcha on every public start endpoint (codes, links, password sign-in)." error={errFor('captcha')}>
        <div className="grid grid-cols-1 gap-4 pb-3 md:grid-cols-2">
          <SelectField label="Provider" value={exp.captcha.provider as 'none' | 'turnstile'} options={[{ id: 'none', label: 'None' }, { id: 'turnstile', label: 'Cloudflare Turnstile' }]}
            onChange={(v) => edit((d) => { d.captcha.provider = v; return d })} />
          {exp.captcha.provider === 'turnstile' && (
            <Field label="Site key" hint="The secret is read from TURNSTILE_SECRET on the server, never from here.">
              <Input aria-label="Turnstile site key" placeholder="0x4AAAAAAA..." value={exp.captcha.site_key ?? ''} onChange={(e) => edit((d) => { d.captcha.site_key = e.target.value; return d })} />
            </Field>
          )}
        </div>
        {exp.captcha.provider === 'turnstile' && (
          <ToggleRow label="Skip for first-party native apps" hint="Registered public native clients don't see the check. A product choice, not a security boundary." checked={exp.captcha.exempt_native_clients} onChange={(v) => edit((d) => { d.captcha.exempt_native_clients = v; return d })} />
        )}
      </SectionCard>

      <div className="sticky bottom-3 z-10 flex flex-wrap items-center gap-3 rounded-6 bg-[var(--lx-surface)] p-2.5 shadow-raised">
        <Button onClick={() => { setSaveError(null); setConfirming(true) }} loading={saving} disabled={!dirty}><Save /> Save sign-in experience</Button>
        <Button variant="ghost" disabled={!dirty || saving} onClick={() => { setExp(saved); setSaveError(null) }}><RotateCcw /> Discard changes</Button>
        {dirty && <TintTag tone="warning">Unsaved changes</TintTag>}
        {justSaved && !dirty && <TintTag tone="positive">Saved</TintTag>}
      </div>
      {saveError && errSection === null && <ErrorMessage error={saveError} />}

      <ConfirmDialog
        isOpen={confirming}
        title="Save the sign-in experience?"
        confirmLabel="Save"
        danger={false}
        stepUp="console_sign_in_experience_change"
        pending={saving}
        onConfirm={save}
        onCancel={() => setConfirming(false)}
      >
        <p>Every app that uses the hosted sign-in follows it from the next sign-in: methods, sign-up, second factor, password rules and bot protection.</p>
      </ConfirmDialog>
    </div>
  )
}

// ── Data retention ──────────────────────────────────────────────────

const CLASS_LABEL: Record<string, string> = {
  login_history: 'Sign-in history',
  audit_log: 'Audit log',
}

function RetentionRow({ policy, onSaved }: { policy: RetentionPolicyView; onSaved: (p: RetentionPolicyView) => void }) {
  const [days, setDays] = useState(policy.retain_days)
  const [basis, setBasis] = useState(policy.legal_basis)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  useEffect(() => { setDays(policy.retain_days); setBasis(policy.legal_basis) }, [policy])
  const dirty = days !== policy.retain_days || basis.trim() !== policy.legal_basis
  const min = policy.minimum_days
  const tooShort = min != null && days > 0 && days < min
  // Saving needs a `console_retention_change` proof: Save opens the confirmation that asks for it.
  const [confirming, setConfirming] = useState(false)
  const label = CLASS_LABEL[policy.data_class] ?? policy.data_class.replace(/_/g, ' ')
  // Shorter than now (forever counts as longest): the next run erases records the current setting keeps.
  const shorter = days > 0 && (policy.retain_days === 0 || days < policy.retain_days)

  const save = async (proof?: string) => {
    setSaving(true); setError(null); setSaved(false)
    try {
      const next = await adminApi.setRetention(policy.data_class, { retain_days: days, legal_basis: basis.trim() || undefined }, proof)
      onSaved(next)
      setSaved(true)
    } catch (err) {
      setError(adminErrorText(err))
    } finally { setSaving(false); setConfirming(false) }
  }

  return (
    <Card className="flex flex-col gap-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="m-0 text-body font-semibold leading-5">{label}</h3>
        <p className="m-0 text-caption text-[var(--lx-fg-muted)]">Updated {fmt.datetime(policy.updated_at)}</p>
      </div>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-[10rem_1fr]">
        <NumberField
          label="Keep for (days)"
          value={days}
          min={0}
          onChange={setDays}
          hint={min != null ? `0 keeps it forever; otherwise at least ${min}.` : '0 keeps it forever.'}
        />
        <Field label="Legal basis">
          <Input aria-label={`Legal basis for ${policy.data_class}`} value={basis} onChange={(e) => setBasis(e.target.value)} />
        </Field>
      </div>
      {tooShort && <p className="m-0 text-label text-[var(--lx-warning-fg)]">Below the minimum of {min} days; the server will refuse it.</p>}
      <div className="flex items-center gap-2">
        <Button variant="outline" onClick={() => { setError(null); setConfirming(true) }} loading={saving} disabled={!dirty}><Save /> Save</Button>
        {saved && !dirty && <TintTag tone="positive">Saved</TintTag>}
      </div>
      <ErrorMessage error={error} />
      <ConfirmDialog
        isOpen={confirming}
        title={`Change how long the ${label.toLowerCase()} is kept?`}
        confirmLabel="Save"
        danger={shorter}
        stepUp="console_retention_change"
        pending={saving}
        onConfirm={save}
        onCancel={() => setConfirming(false)}
      >
        <p>{days === 0
          ? 'Records of this kind are kept forever.'
          : `Records older than ${days} days are erased by the next retention run${shorter ? ', including ones the current setting still keeps. They can\'t be brought back' : ''}.`}</p>
      </ConfirmDialog>
    </Card>
  )
}

function RetentionSection() {
  const [schedule, setSchedule] = useState<RetentionSchedule | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    adminApi.retention().then(setSchedule).catch((err) => setError(adminErrorText(err)))
  }, [])

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h2 className="m-0 text-title font-semibold leading-7">Data retention</h2>
        <p className="m-0 mt-1 text-body-sm leading-5 text-[var(--lx-fg-muted)]">How long each kind of record is kept before the retention job erases it.</p>
      </div>
      {error ? <ErrorMessage error={`Couldn't load the retention schedule: ${error}`} /> : !schedule ? (
        <div role="status" aria-busy="true" aria-label="Loading the retention schedule"><Skeleton className="h-40" /></div>
      ) : schedule.policies.length === 0 ? (
        <EmptyState compact title="No retention policies are set">The server uses its configured defaults.</EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          {schedule.policies.map((p) => (
            <RetentionRow
              key={p.data_class}
              policy={p}
              onSaved={(next) => setSchedule((s) => s && { ...s, policies: s.policies.map((x) => (x.data_class === next.data_class ? next : x)) })}
            />
          ))}
        </div>
      )}
    </div>
  )
}

// ── Page ────────────────────────────────────────────────────────────

/**
 * The sign-in experience and the retention schedule. Session lifetimes are set in the server
 * configuration; no route changes them, so this page does not offer them.
 */
export default function SettingsPage() {
  return (
    <SoftPage>
      <SoftPageHeader title="Settings" subtitle="What the hosted sign-in offers, and how long records are kept." />
      <div className="flex max-w-4xl flex-col gap-10">
        <SignInExperienceSection />
        <RetentionSection />
      </div>
    </SoftPage>
  )
}
