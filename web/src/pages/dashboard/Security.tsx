import { useState, useEffect } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Link } from 'react-router'
import { adminApi, type SecurityEvent } from '@/lib/api'
import { adminErrorText, getSignInExperience, type SignInExperienceRow } from '@/lib/api-helpers'
import { Card, CardTitleRow, EmptyState, Skeleton, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { linkClass } from '@/components/dashboard/shared'
import { cn, fmt } from '@/lib/utils'
import { Lock, Eye } from 'lucide-react'

const FACTOR_LABEL: Record<string, string> = { totp: 'Authenticator app', webauthn: 'Passkey or security key', backup_code: 'Backup codes' }
const POLICY_LABEL: Record<string, string> = {
  no_prompt: 'Never prompted',
  prompt_only_at_sign_in: 'Prompted at sign-in',
  prompt_at_sign_in_and_sign_up: 'Prompted at sign-in and sign-up',
  mandatory: 'Mandatory for everyone',
}

function passwordItems(exp: SignInExperienceRow): string[] {
  const p = exp.password_policy
  const items = [`${p.min_length} to ${p.max_length} characters`]
  const needs = [p.require_uppercase && 'an uppercase letter', p.require_lowercase && 'a lowercase letter', p.require_digit && 'a digit', p.require_special && 'a symbol'].filter(Boolean)
  if (needs.length) items.push(`Needs ${needs.join(', ')}`)
  items.push(p.max_age_days > 0 ? `Expires after ${p.max_age_days} days` : 'Never expires')
  if (p.password_history_count > 0) items.push(`Last ${p.password_history_count} passwords cannot be reused`)
  items.push({ enforce: 'Breached passwords rejected', warn: 'Breached passwords warned about', off: 'No breach check' }[p.breach_check_mode] ?? `Breach check: ${p.breach_check_mode}`)
  return items
}

function mfaItems(exp: SignInExperienceRow): string[] {
  const items = [POLICY_LABEL[exp.mfa.policy] ?? exp.mfa.policy]
  items.push(exp.mfa.factors.length ? `Factors: ${exp.mfa.factors.map((f) => FACTOR_LABEL[f] ?? f).join(', ')}` : 'No second factors offered')
  const a = exp.mfa.adaptive
  const signals = [a.new_country && 'new country', a.untrusted_device && 'untrusted device', a.geo_velocity && 'impossible travel', a.inactivity_days !== undefined && `${a.inactivity_days} days inactive`].filter(Boolean)
  items.push(signals.length ? `Also asked on: ${signals.join(', ')}` : 'No adaptive signals')
  items.push(exp.passkey_sign_in ? 'Passkey sign-in on' : 'Passkey sign-in off')
  return items
}

/**
 * Security overview: the password and second-factor rules in force (from the sign-in
 * experience, edited under Settings) and recent warning-level security events.
 */
export default function Security() {
  const [exp, setExp] = useState<SignInExperienceRow | null>(null)
  const [expError, setExpError] = useState('')
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [eventsError, setEventsError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    getSignInExperience().then(setExp).catch((err) => setExpError(adminErrorText(err)))
    adminApi.securityEvents({ severity: 'warning', limit: 20 })
      .then((r) => setEvents(r.events.slice(0, 20)))
      .catch((err) => setEventsError(err?.message || 'Could not load security events.'))
      .finally(() => setLoading(false))
  }, [])

  const sectionLink = cn(linkClass, 'inline-flex min-h-9 items-center rounded-full px-2 text-body-sm hover:bg-[var(--lx-hover)] hover:no-underline')

  return (
    <SoftPage>
      <SoftPageHeader title="Security" subtitle="The sign-in rules in force and the warnings worth a look" />

      <ErrorMessage error={expError && `Could not load the sign-in rules: ${expError}`} />

      <SoftSection
        title="Sign-in rules"
        footnote={exp ? <>Change these under <Link to="/dashboard/settings" className={linkClass}>Settings</Link>.</> : undefined}
      >
        <div className="grid gap-4 md:grid-cols-2">
          {exp ? (
            <>
              <PolicyCard title="Password policy" items={passwordItems(exp)} icon={<Lock />} />
              <PolicyCard title="Two-step verification" items={mfaItems(exp)} icon={<Eye />} />
            </>
          ) : !expError && (
            <>
              <Skeleton className="h-52" />
              <Skeleton className="h-52" />
            </>
          )}
        </div>
      </SoftSection>

      <SoftSection title="Recent warnings" action={<Link to="/dashboard/security-events" className={sectionLink}>All security events</Link>}>
        <ErrorMessage error={eventsError} />
        {loading ? <Skeleton className="h-40" /> : events.length === 0 ? (
          !eventsError && <Card><EmptyState title="Nothing to review">No failed sign-ins, lockouts or suspensions recorded recently.</EmptyState></Card>
        ) : (
          <SoftList>
            {events.map((e) => (
              <SoftListRow
                key={e.id}
                title={e.action}
                subtitle={(
                  <span className="block truncate">
                    <Link to={`/dashboard/users/${e.user_id}`} className="hover:text-[var(--lx-accent-fg)] hover:underline">{e.user_email || `${e.user_id.slice(0, 8)}…`}</Link>
                    {' · '}{e.ip_address}{e.details ? ` · ${e.details}` : ''}
                  </span>
                )}
                detail={fmt.relative(e.timestamp)}
                trailing={<TintTag tone="warning">warning</TintTag>}
              />
            ))}
          </SoftList>
        )}
      </SoftSection>
    </SoftPage>
  )
}

function PolicyCard({ title, items, icon }: { title: string; items: string[]; icon: React.ReactNode }) {
  return (
    <Card>
      <div className="flex items-center gap-2.5">
        <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)] [&_svg]:size-[18px]">{icon}</span>
        <CardTitleRow title={title} />
      </div>
      <ul className="m-0 mt-3 flex list-none flex-col gap-2 p-0">
        {items.map((item) => (
          <li key={item} className="flex items-start gap-2.5 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
            <span className="mt-[7px] size-1.5 shrink-0 rounded-full bg-[var(--lx-border-strong)]" aria-hidden="true" />
            {item}
          </li>
        ))}
      </ul>
    </Card>
  )
}
