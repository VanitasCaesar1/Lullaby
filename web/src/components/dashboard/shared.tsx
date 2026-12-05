/**
 * Small pieces the console pages share, on the Soft UI kit: a labelled field, a toggle row, a select, a number
 * input, a copy button, a confirm dialog, a pager and the loading and error states. shadcn parts for controls,
 * the soft kit for surfaces (src/components/soft/soft-kit.tsx).
 */

import {
  Children, cloneElement, isValidElement, useCallback, useEffect, useId, useRef, useState,
  type ComponentProps, type ReactElement, type ReactNode,
} from 'react'
import { Check, Copy, Search } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/shadcn/input-group'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/shadcn/select'
import { Switch } from '@/components/shadcn/switch'
import { SoftField } from '@/components/soft/soft-kit'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { cn } from '@/lib/utils'
import { describeError } from '@/lib/errors'
import { consoleRoleLabel, isOwnerRole } from '@/lib/consoleRoles'
import { getLocale } from '@/lib/i18n'
import type { StepUpPurpose } from '@/lib/api/console'
import { useStepUp, type StepUpFactors } from './StepUpFields'

export { ListSkeleton } from '@/components/soft/soft-kit'

/** A blue text link inside a table cell or a sentence. */
export const linkClass = 'font-medium text-[var(--lx-accent-fg)] outline-none hover:underline focus-visible:underline'


/** "Showing 1-25 of 57 users" with Previous and Next. Sits under a table, on the canvas. Without a `total`, pass `hasNext`. */
export function Pager({
  page, pageSize, total, hasNext, loading, noun, onPage,
}: {
  page: number
  pageSize: number
  total?: number
  hasNext?: boolean
  loading?: boolean
  noun: string
  onPage: (page: number) => void
}) {
  const lastPage = total === undefined ? page : Math.max(1, Math.ceil(total / pageSize))
  const from = total === 0 ? 0 : (page - 1) * pageSize + 1
  const to = total === undefined ? page * pageSize : Math.min(total, page * pageSize)
  const more = total === undefined ? !!hasNext : page < lastPage
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-1">
      <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
        {total === undefined ? `Showing ${from}–${to} ${noun}` : `Showing ${from}–${to} of ${total.toLocaleString(getLocale())} ${noun}`}
      </p>
      <div className="flex items-center gap-2">
        <Button variant="outline" disabled={page <= 1 || loading} onClick={() => onPage(page - 1)}>Previous</Button>
        <span className="text-label tabular-nums text-[var(--lx-fg-muted)]">{total === undefined ? `Page ${page}` : `Page ${page} of ${lastPage}`}</span>
        <Button variant="outline" disabled={!more || loading} onClick={() => onPage(page + 1)}>Next</Button>
      </div>
    </div>
  )
}

/** A search box: shadcn InputGroup with a leading magnifier. The accessible name is `label`. */
export function SearchField({
  label, placeholder, value, onChange, className,
}: {
  label: string
  placeholder?: string
  value: string
  onChange: (v: string) => void
  className?: string
}) {
  return (
    <InputGroup className={cn('min-w-[220px] flex-1 sm:max-w-sm', className)}>
      <InputGroupAddon><Search aria-hidden /></InputGroupAddon>
      <InputGroupInput type="search" aria-label={label} placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} />
    </InputGroup>
  )
}

/** A switch row: label and hint on the left, the shadcn Switch on the right. */
export function ToggleRow({
  label, hint, checked, onChange, disabled,
}: {
  label: string
  hint?: string
  checked: boolean
  onChange: (v: boolean) => void
  disabled?: boolean
}) {
  return (
    <div className="flex min-h-11 items-center justify-between gap-4 py-1.5">
      <div className="min-w-0">
        <p className="m-0 text-body leading-5">{label}</p>
        {hint && <p className="m-0 mt-0.5 text-label leading-5 text-[var(--lx-fg-muted)]">{hint}</p>}
      </div>
      <Switch aria-label={label} checked={checked} onCheckedChange={(v) => onChange(v)} disabled={disabled} />
    </div>
  )
}

/**
 * A labelled field. The single child gets the `id` the label points at, so a click on the label focuses the control
 * and the label is its accessible name. Pass `htmlFor` when the child is not a plain element.
 */
export function Field({
  label, hint, error, children, className, htmlFor, required,
}: {
  label: ReactNode
  hint?: ReactNode
  error?: ReactNode
  children: ReactNode
  className?: string
  htmlFor?: string
  required?: boolean
}) {
  const auto = useId()
  const only = Children.count(children) === 1 && isValidElement(children) ? (children as ReactElement<{ id?: string }>) : null
  const id = htmlFor ?? only?.props.id ?? auto
  return (
    <SoftField label={label} htmlFor={id} help={hint} error={error} required={required} className={className}>
      {only && !only.props.id && !htmlFor ? cloneElement(only, { id }) : children}
    </SoftField>
  )
}

const EMPTY = '__none__'

/** The shadcn Select without a label, for a filter bar. An empty string option is "no filter". */
export function ChoiceSelect<T extends string>({
  label, value, options, onChange, className, id, disabled,
}: {
  label: string
  value: T
  options: { id: T; label: string }[]
  onChange: (v: T) => void
  className?: string
  id?: string
  disabled?: boolean
}) {
  const enc = (v: string) => (v === '' ? EMPTY : v)
  const items = options.map((o) => ({ value: enc(o.id), label: o.label }))
  return (
    <Select
      value={enc(value)}
      items={items}
      disabled={disabled}
      onValueChange={(v) => { if (v !== null) onChange((v === EMPTY ? '' : v) as T) }}
    >
      <SelectTrigger id={id} aria-label={label} className={cn('w-full', className)}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent alignItemWithTrigger={false}>
        {items.map((i) => <SelectItem key={i.value} value={i.value}>{i.label}</SelectItem>)}
      </SelectContent>
    </Select>
  )
}

export function SelectField<T extends string>({
  label, value, options, onChange, hint, className,
}: {
  label: string
  value: T
  options: { id: T; label: string }[]
  onChange: (v: T) => void
  hint?: string
  className?: string
}) {
  const id = useId()
  return (
    <SoftField label={label} htmlFor={id} help={hint} className={className}>
      <ChoiceSelect id={id} label={label} value={value} options={options} onChange={onChange} />
    </SoftField>
  )
}

/** Integer input that keeps what is typed while it is not a number yet. */
export function NumberField({
  label, value, onChange, min, max, hint, className,
}: {
  label: string
  value: number
  onChange: (n: number) => void
  min?: number
  max?: number
  hint?: string
  className?: string
}) {
  const [draft, setDraft] = useState(String(value))
  useEffect(() => { setDraft(String(value)) }, [value])
  return (
    <Field label={label} hint={hint} className={className}>
      <Input
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        value={draft}
        onChange={(e) => {
          setDraft(e.target.value)
          const n = Number(e.target.value)
          if (e.target.value.trim() !== '' && Number.isInteger(n)) onChange(n)
        }}
        onBlur={() => setDraft(String(value))}
      />
    </Field>
  )
}

/** A console role as text, no pill: the Owner in the foreground colour at 500, every other role muted. */
export function RoleText({ role, label, className }: { role: string | undefined | null; /** What to print instead of the console's label (an organization's role names). */ label?: ReactNode; className?: string }) {
  return (
    <span className={cn(isOwnerRole(role) ? 'font-medium text-[var(--lx-fg)]' : 'text-[var(--lx-fg-muted)]', className)}>
      {label ?? consoleRoleLabel(role)}
    </span>
  )
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false)
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      aria-label={label}
      className="shrink-0 text-[var(--lx-fg-muted)]"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(() => {
          setDone(true)
          setTimeout(() => setDone(false), 1500)
        }).catch(() => {})
      }}
    >
      {done ? <Check /> : <Copy />}
    </Button>
  )
}

/** A value in a recessed tray with its copy button: a token, a secret, a redirect URI. */
export function CopyValue({ value, label, className, 'data-testid': testId }: { value: string; label: string; className?: string; 'data-testid'?: string }) {
  return (
    <div className={cn('flex items-start gap-1 rounded-control bg-[var(--lx-bg-subtle)] py-1.5 pl-3.5 pr-1.5', className)}>
      <code data-testid={testId} className="min-w-0 flex-1 select-all break-all py-1.5 font-mono text-label leading-5">{value}</code>
      <CopyButton text={value} label={label} />
    </div>
  )
}

/**
 * Confirm before a destructive or consequential action. Replaces `window.confirm` and the HeroUI Modal.
 *
 * With `stepUp` (a purpose the server guards, see site/content/docs/operations/admin-console.mdx) the dialog also asks the person to
 * prove it is them (authenticator code, passkey or a code by SMS or email) and calls `onConfirm(proof)`; send the proof
 * with the action through `stepUpHeaders(proof)`. Without it `onConfirm` gets no argument.
 */
export function ConfirmDialog({
  isOpen, title, children, confirmLabel, pending, danger = true, error, stepUp, stepUpFactors, stepUpOrganizationId, stepUpBackupCode, confirmDisabled, onConfirm, onCancel,
}: {
  isOpen: boolean
  title: string
  children: ReactNode
  confirmLabel: string
  pending?: boolean
  danger?: boolean
  error?: string | null
  stepUp?: StepUpPurpose
  /** The person's factors as the page knows them, fresher than the signed-in profile (see `useStepUp`). */
  stepUpFactors?: StepUpFactors
  /** The organization an anchored-per-organization purpose (`sso_link_remove`) is for. */
  stepUpOrganizationId?: string
  /** Also offer "Backup code" (a route that takes an unused backup code in its body in place of a proof); `onConfirm` then gets the code as its second argument and no proof. */
  stepUpBackupCode?: boolean
  /** Hold the confirm button until what the dialog asks for is filled in (so a proof is not spent on a form that will be refused). */
  confirmDisabled?: boolean
  onConfirm: (proof?: string, backupCode?: string) => void
  onCancel: () => void
}) {
  const proof = useStepUp(stepUp, isOpen, stepUpFactors, stepUpOrganizationId, stepUpBackupCode)
  const [minting, setMinting] = useState(false)
  const [proofError, setProofError] = useState<string | null>(null)
  useEffect(() => { if (isOpen) setProofError(null) }, [isOpen])
  const confirm = async () => {
    if (!stepUp) { onConfirm(); return }
    setMinting(true); setProofError(null)
    try {
      const answer = await proof.answer()
      onConfirm(answer.proof, answer.code)
    } catch (err) {
      setProofError(describeError(err, "Couldn't confirm it's you. Try again."))
    } finally { setMinting(false) }
  }
  return (
    <Dialog open={isOpen} onOpenChange={(open) => { if (!open && !pending && !minting) onCancel() }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="pr-8">{title}</DialogTitle>
        </DialogHeader>
        <div className="flex flex-col gap-3 text-body-sm leading-5 text-[var(--lx-fg-muted)] [&_p]:m-0">{children}</div>
        {stepUp ? proof.fields : null}
        <ErrorMessage error={proofError ?? error} />
        <DialogFooter>
          <Button variant="outline" onClick={onCancel} disabled={pending || minting}>Cancel</Button>
          <Button variant={danger ? 'destructive' : 'default'} onClick={confirm} loading={pending || minting} disabled={confirmDisabled || (!!stepUp && !proof.ready)}>{confirmLabel}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Mints the step-up proof a `FormDialog` asked for; `undefined` when the dialog asks for none. Throws with a readable message. */
export type MintProof = () => Promise<string | undefined>

/**
 * A dialog around a form: title, fields, an error line, Cancel and the submit button. Replaces the HeroUI Modal forms.
 *
 * With `stepUp` (a purpose the server guards) the form also asks the person to confirm it is them, as `ConfirmDialog`
 * does. `onSubmit` gets `mintProof`: check the form first, then `await mintProof()` and send the proof with
 * `stepUpHeaders(proof)`. Minting spends the authenticator code, so a form the page refuses should not mint one.
 */
export function FormDialog({
  open, title, formId, submitLabel, busy, error, stepUp, stepUpOrganizationId, onSubmit, onClose, wide, children,
}: {
  open: boolean
  title: ReactNode
  formId: string
  submitLabel: string
  busy?: boolean
  error?: string | null
  stepUp?: StepUpPurpose
  /** The organization an anchored-per-organization purpose (`setup_link_manage`) is for. */
  stepUpOrganizationId?: string
  onSubmit: (mintProof: MintProof) => void
  onClose: () => void
  wide?: boolean
  children: ReactNode
}) {
  const proof = useStepUp(stepUp, open, undefined, stepUpOrganizationId)
  const mintProof: MintProof = async () => {
    if (!stepUp) return undefined
    try {
      return await proof.collect()
    } catch (err) {
      throw new Error(describeError(err, "Couldn't confirm it's you. Try again."))
    }
  }
  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o && !busy) onClose() }}>
      <DialogContent className={cn(wide ? 'sm:max-w-xl' : 'sm:max-w-md')}>
        <DialogHeader>
          <DialogTitle className="pr-8">{title}</DialogTitle>
        </DialogHeader>
        <div className="-mx-1 max-h-[60vh] overflow-y-auto overflow-x-hidden px-1 py-1">
          <form id={formId} onSubmit={(e) => { e.preventDefault(); onSubmit(mintProof) }} className="flex flex-col gap-4">{children}</form>
          {stepUp ? <div className="mt-4">{proof.fields}</div> : null}
          <ErrorMessage error={error} className="mt-4" />
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button type="submit" form={formId} loading={busy} disabled={!!stepUp && !proof.ready}>{submitLabel}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Splits free text on commas, spaces and newlines into trimmed, non-empty items. */
export function splitList(text: string): string[] {
  return text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)
}

export interface ConfirmOptions {
  title: string
  /** What happens, and what it costs ("Signs the device out. It has to sign in again."). */
  description?: ReactNode
  /** The action's own words ("Revoke", "Remove"), never a bare "OK". */
  confirmLabel: string
  /** Destructive confirmations carry the danger tone. */
  destructive?: boolean
}

/**
 * `const { confirm, dialog } = useConfirm()`: render `{dialog}` once in the page and `await confirm({...})` where a
 * confirmation is needed. The dialog is `ConfirmDialog`; the promise is true on the confirm button and false on
 * Cancel, Escape or an outside click. A confirmation the server guards with a step-up proof uses `ConfirmDialog`
 * with `stepUp` directly.
 */
export function useConfirm() {
  const [options, setOptions] = useState<ConfirmOptions | null>(null)
  const last = useRef<ConfirmOptions | null>(null)
  const resolver = useRef<((ok: boolean) => void) | null>(null)
  if (options) last.current = options
  const shown = options ?? last.current

  const confirm = useCallback((next: ConfirmOptions) => {
    resolver.current?.(false)
    return new Promise<boolean>((resolve) => {
      resolver.current = resolve
      setOptions(next)
    })
  }, [])
  const settle = useCallback((ok: boolean) => {
    resolver.current?.(ok)
    resolver.current = null
    setOptions(null)
  }, [])

  const dialog = (
    <ConfirmDialog
      isOpen={options !== null}
      title={shown?.title ?? ''}
      confirmLabel={shown?.confirmLabel ?? ''}
      danger={!!shown?.destructive}
      onConfirm={() => settle(true)}
      onCancel={() => settle(false)}
    >
      {shown?.description ? <p>{shown.description}</p> : null}
    </ConfirmDialog>
  )
  return { confirm, dialog }
}
