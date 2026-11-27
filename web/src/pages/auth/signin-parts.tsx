/**
 * The few parts every hosted sign-in step shares: heading, back button, the one primary action with its pending
 * state, the error notice, a numeric code field, a password field with show/hide and a text link. They are composed
 * from the shadcn controls and the soft kit; the kit has no heading, OTP or password part of its own.
 */
import type { ReactNode } from 'react'
import { useId, useState } from 'react'
import { ArrowLeft, Check, Eye, EyeOff } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/shadcn/input-group'
import { Spinner } from '@/components/shadcn/spinner'
import { Notice, SoftField } from '@/components/soft/soft-kit'
import { useClientBranding } from '@/lib/branding'
import { getOAuthParams } from '@/lib/oauth'
import { safeUrl } from '@/lib/safeUrl'
import { cn } from '@/lib/utils'
import { tr } from '@/lib/i18n'

/** The page's one heading and its one quiet line. */
export function StepHeader({ title, children, className }: { title: ReactNode; children?: ReactNode; className?: string }) {
  return (
    <div className={cn('mb-8 text-center', className)}>
      <h1 className="m-0 text-balance text-[26px] font-semibold leading-8 tracking-tight text-[var(--soft-ink)]">{title}</h1>
      {children ? <div className="m-0 mt-2 text-balance text-[15px] leading-6 text-[var(--soft-ink-2)]">{children}</div> : null}
    </div>
  )
}

/** The ghost "Back" above a step's heading. */
export function BackButton({
  onClick, children, label,
}: { onClick: () => void; children?: ReactNode; label?: string }) {
  return (
    <div className="mb-3">
      <Button type="button" variant="ghost" size="sm" className="-ml-2" onClick={onClick} aria-label={label ?? tr('parts.go_back', "Go back")}>
        <ArrowLeft aria-hidden /> {children ?? tr('parts.back', "Back")}
      </Button>
    </div>
  )
}

/** The step's primary action: full width, one line, "...ing" label while it works. */
export function SubmitButton({
  pending = false, busy, disabled = false, type = 'submit', onClick, id, children,
}: {
  id?: string
  pending?: boolean
  /** The label while pending, for example "Continuing...". */
  busy?: string
  disabled?: boolean
  type?: 'submit' | 'button'
  onClick?: () => void
  children: ReactNode
}) {
  return (
    <Button id={id} type={type} className="w-full" disabled={pending || disabled} aria-busy={pending || undefined} onClick={onClick}>
      {pending ? <><Spinner aria-hidden /> {busy ?? tr('parts.working', "Working...")}</> : children}
    </Button>
  )
}

/** An error the person can read now. Renders nothing for an empty message. */
export function FormError({ error, className }: { error: ReactNode; className?: string }) {
  if (!error) return null
  return <Notice tone="error" className={className}>{error}</Notice>
}

/** Blue text link, the quiet second action under a primary. */
export function TextLink({ href, children, external = false, className }: {
  href: string
  children: ReactNode
  external?: boolean
  className?: string
}) {
  return (
    <a
      href={href}
      {...(external ? { target: '_blank', rel: 'noopener' } : {})}
      className={cn('rounded-full text-[15px] font-semibold text-[var(--primary-text)] outline-none hover:underline focus-visible:ring-2 focus-visible:ring-[var(--primary-fill)]', className)}
    >
      {children}
    </a>
  )
}

/**
 * A notice the person must read before they accept it (the terms), opened in a new tab: its address from the server
 * passes `safeUrl`, else the title shows without a link.
 */
export function NoticeLink({ href, children }: { href: string; children: ReactNode }) {
  const safe = safeUrl(href)
  if (!safe) return <span className="block text-[15px] font-semibold text-[var(--soft-ink)]">{children}</span>
  return <TextLink href={safe} external className="block">{children}</TextLink>
}

/** A text-sized link for the legal line: 13px, still blue. */
export function LegalLink({ href, children }: { href: string; children: ReactNode }) {
  const safe = safeUrl(href)
  if (!safe) return <span>{children}</span>
  return (
    <a href={safe} target="_blank" rel="noopener" className="font-medium text-[var(--primary-text)] hover:underline">
      {children}
    </a>
  )
}

/**
 * The "By continuing, you agree to..." caption under a step: the signing-in app's own terms and privacy policy, from
 * its branding. An app with neither shows nothing.
 */
export function LegalLine({ lead, className }: { lead: string; className?: string }) {
  const branding = useClientBranding(getOAuthParams().clientId)
  const terms = safeUrl(branding?.termsUrl)
  const privacy = safeUrl(branding?.privacyUrl)
  if (!terms && !privacy) return null
  return (
    <p className={cn('m-0 text-center text-[13px] leading-5 text-pretty text-[var(--soft-muted)]', className)}>
      {lead}{' '}
      {terms ? <LegalLink href={terms}>{tr('parts.terms', "Terms")}</LegalLink> : null}
      {terms && privacy ? ' and ' : null}
      {privacy ? <LegalLink href={privacy}>{tr('parts.privacy_policy', "Privacy Policy")}</LegalLink> : null}
    </p>
  )
}

/** A hairline between the primary and the other ways in. */
export function OtherWays({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn('mt-6 flex flex-col gap-2 border-t border-[var(--soft-line)] pt-4', className)}>
      {children}
    </div>
  )
}

/**
 * The verification code: one numeric field (paste works, non-digits are dropped), centred and spaced.
 * `onComplete` runs once the value reaches `length` digits, as the per-digit boxes' onComplete did.
 */
export function OtpField({
  value, onChange, onComplete, label = '6-digit verification code', length = 6, autoFocus = true, id, error,
}: {
  value: string
  onChange: (next: string) => void
  onComplete?: (code: string) => void
  label?: string
  length?: number
  autoFocus?: boolean
  id?: string
  error?: ReactNode
}) {
  const auto = useId()
  const fieldId = id ?? auto
  return (
    <SoftField label={label} htmlFor={fieldId} error={error}>
      <Input
        id={fieldId}
        name="code"
        value={value}
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={length}
        placeholder={'0'.repeat(length)}
        autoFocus={autoFocus}
        className="h-12 text-center text-xl font-semibold tracking-[0.4em] placeholder:tracking-[0.4em]"
        onChange={(e) => {
          const digits = e.target.value.replace(/\D/g, '').slice(0, length)
          onChange(digits)
          if (digits.length === length) onComplete?.(digits)
        }}
        onPaste={(e) => {
          // A pasted "123 456" must land whole even though maxLength would cut the raw text.
          const digits = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, length)
          if (!digits) return
          e.preventDefault()
          onChange(digits)
          if (digits.length === length) onComplete?.(digits)
        }}
      />
    </SoftField>
  )
}

/** A password input with a show/hide button inside the field. */
export function PasswordField({
  label, value, onChange, autoComplete, placeholder, autoFocus, name, id, help,
}: {
  label: string
  value: string
  onChange: (next: string) => void
  autoComplete: string
  placeholder?: string
  autoFocus?: boolean
  name?: string
  id?: string
  help?: ReactNode
}) {
  const auto = useId()
  const fieldId = id ?? auto
  const [shown, setShown] = useState(false)
  return (
    <SoftField label={label} htmlFor={fieldId} help={help}>
      <InputGroup>
        <InputGroupInput
          id={fieldId}
          name={name}
          type={shown ? 'text' : 'password'}
          placeholder={placeholder}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          autoFocus={autoFocus}
        />
        <InputGroupAddon align="inline-end">
          <InputGroupButton
            size="icon-sm"
            aria-label={shown ? tr('parts.hide_password', "Hide password") : tr('parts.show_password', "Show password")}
            aria-pressed={shown}
            onClick={() => setShown((s) => !s)}
          >
            {shown ? <EyeOff aria-hidden /> : <Eye aria-hidden />}
          </InputGroupButton>
        </InputGroupAddon>
      </InputGroup>
    </SoftField>
  )
}

/** An error region that is always mounted, so a screen reader hears the message when it appears. */
export function LiveError({ error, className }: { error: ReactNode; className?: string }) {
  return (
    <div role="alert" className={className}>
      {error ? (
        <p className="m-0 rounded-[20px] bg-[var(--c-error-surface)] px-4 py-3 text-[14px] font-medium leading-5 text-[var(--c-error)]">
          {error}
        </p>
      ) : null}
    </div>
  )
}

/** The round icon (or app logo) that opens a status, consent or device page. */
export function IconBadge({ tone = 'info', children, className }: {
  tone?: 'info' | 'positive' | 'warning' | 'error'
  children: ReactNode
  className?: string
}) {
  const t = {
    info: 'bg-[var(--c-data-surface)] text-[var(--primary-text)]',
    positive: 'bg-[var(--c-positive-surface)] text-[var(--c-positive)]',
    warning: 'bg-[var(--c-warning-surface)] text-[var(--c-warning)]',
    error: 'bg-[var(--c-error-surface)] text-[var(--c-error)]',
  }[tone]
  return (
    <div aria-hidden className={cn('mx-auto mb-4 flex size-16 items-center justify-center rounded-full [&_svg]:size-7', t, className)}>
      {children}
    </div>
  )
}

/** What an app asks for, one tick per line, on a recessed tray. */
export function ScopeList({ scopes, describe }: { scopes: string[]; describe: Record<string, string> }) {
  return (
    <ul className="m-0 flex list-none flex-col rounded-[24px] bg-[var(--soft-tray)] px-4 py-1 [&>li+li]:border-t [&>li+li]:border-[var(--soft-line)]">
      {scopes.map((scope) => (
        <li key={scope} className="flex items-center gap-3 py-3 text-[15px] leading-5 text-[var(--soft-ink)]">
          <span aria-hidden className="grid size-5 shrink-0 place-items-center rounded-full bg-[var(--c-positive-surface)] text-[var(--c-positive)]">
            <Check className="size-3" strokeWidth={3} />
          </span>
          {describe[scope] || scope}
        </li>
      ))}
    </ul>
  )
}
