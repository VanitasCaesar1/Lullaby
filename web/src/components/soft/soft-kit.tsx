import { Children, cloneElement, isValidElement, useContext, useId, useRef, type ComponentProps, type KeyboardEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Ellipsis } from 'lucide-react'
import { cn } from '@/lib/utils'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/shadcn/dropdown-menu'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { PanelTargetContext, usePageFrameClaim } from '@/components/shell/frame-claim'

/**
 * The soft kit, one component per job (site/content/docs/design/components.mdx): rules instead of boxes (a SoftSection
 * is a ruled block, a SoftList a column of ruled rows, a Tray a ruled block on a page and a filled group on the hosted
 * card), a hairline Card (radius step 5), short-noun section titles, the accent only for the selection, the one action
 * and the news. Colours, sizes and corners are the tokens in src/styles/tokens.css (Layer 2 only).
 */
/**
 * The soft surface: ink colour and the .soft scope. The tokens are global (src/styles/tokens.css), so shadcn parts
 * work inside it with no other wrapper.
 */
export function SoftScope({ className, ...props }: ComponentProps<'div'>) {
  return <div {...props} className={cn('soft', className)} />
}

export function SoftSection({
  title,
  action,
  footnote,
  children,
  className,
  ...props
}: Omit<ComponentProps<'section'>, 'title'> & {
  title?: ReactNode
  /** A text action or a control on the title row. */
  action?: ReactNode
  /** Explanations go here, not in the title. */
  footnote?: ReactNode
}) {
  return (
    <section {...props} className={cn('flex min-w-0 flex-col gap-3 border-t border-[var(--lx-border-interactive)] pt-3', className)}>
      {title || action ? (
        <div className="flex min-h-9 items-center justify-between gap-3">
          {title ? <h2 className="m-0 truncate text-title-sm">{title}</h2> : <span />}
          {action ? <div className="flex shrink-0 flex-nowrap items-center gap-2">{action}</div> : null}
        </div>
      ) : null}
      {children}
      {footnote ? <p className="m-0 text-body-sm text-[var(--lx-fg-muted)]">{footnote}</p> : null}
    </section>
  )
}

/**
 * A group of related rows or cards. In the console and the account center it is a ruled block with no fill (a hairline
 * above and below); on the hosted card (`.sf`) it stays a filled group (`--lx-tray`, radius step 6).
 */
export function Tray({ className, ...props }: ComponentProps<'div'>) {
  return (
    <div
      {...props}
      className={cn(
        'border-y border-[var(--lx-border)] py-2.5 in-[.sf]:rounded-6 in-[.sf]:border-0 in-[.sf]:bg-[var(--lx-tray)] in-[.sf]:p-2.5',
        className,
      )}
    />
  )
}

/**
 * A card (radius step 5, 16px at the default). Both elevations draw a 1px hairline and no lift (`--lx-shadow-raised` is
 * the hairline itself): `raised` (the default) on the surface colour, `flush` as an inset ring, for a card inside a
 * card or on a coloured page. The hosted card draws its own shadow (signin-frame.css), not this one.
 */
export function Card({ elevation = 'raised', className, ...props }: ComponentProps<'div'> & { elevation?: 'raised' | 'flush' }) {
  return (
    <div
      {...props}
      data-elevation={elevation}
      className={cn(
        'min-w-0 rounded-5 bg-[var(--lx-surface)] p-[var(--lx-card-padding)]',
        elevation === 'raised' ? 'shadow-raised' : 'ring-1 ring-inset ring-[var(--lx-border)]',
        className,
      )}
    />
  )
}

/** @deprecated Use `Card`; kept for one release. */
export const SoftCard = Card

/** Card title row: what it is, one quiet line, and an optional action on the right. */
export function CardTitleRow({
  title,
  subtitle,
  action,
  className,
}: {
  title: ReactNode
  subtitle?: ReactNode
  action?: ReactNode
  className?: string
}) {
  return (
    <div className={cn('flex min-w-0 items-start justify-between gap-3', className)}>
      <div className="min-w-0">
        <h3 className="m-0 truncate text-title-sm font-semibold">{title}</h3>
        {subtitle ? <p className="m-0 mt-0.5 text-label leading-5 text-[var(--lx-fg-muted)]">{subtitle}</p> : null}
      </div>
      {action ? <div className="flex shrink-0 flex-nowrap items-center gap-1">{action}</div> : null}
    </div>
  )
}

/**
 * The heading of a hosted card (sign-in, consent, a status page): an optional logo or icon, the heading, and one
 * quiet line. Its parts carry the public part names (`lx-card-header`, `lx-logo`, `lx-title`, `lx-subtitle`); `state`
 * sets `data-lx-state` on the header when the card reports an outcome.
 */
export function CardHeader({
  title,
  subtitle,
  logo,
  role,
  state,
  className,
}: {
  title: ReactNode
  subtitle?: ReactNode
  logo?: ReactNode
  /** `alert` for a heading that reports a failure as the page appears. */
  role?: 'alert'
  /** The outcome the card reports: `success` (it worked) or `error`. */
  state?: 'success' | 'error'
  className?: string
}) {
  return (
    <div data-lx-part="card-header" data-lx-state={state} className={cn('mb-8 flex flex-col items-center text-center', className)}>
      {logo ? <div data-lx-part="logo" className="mb-4">{logo}</div> : null}
      <h1 data-lx-part="title" role={role} className="m-0 text-balance font-display text-heading text-[var(--lx-fg)]">{title}</h1>
      {subtitle ? <div data-lx-part="subtitle" className="m-0 mt-2 text-balance text-body leading-6 text-[var(--lx-fg-muted)]">{subtitle}</div> : null}
    </div>
  )
}

/**
 * A section or card link: muted text, no fill. On hover the text turns to `--lx-fg` and an arrow in it moves 3px
 * towards its direction (no background).
 */
export function TextAction({ className, type = 'button', ...props }: ComponentProps<'button'>) {
  return (
    <button
      {...props}
      type={type}
      className={cn(
        'group/action inline-flex min-h-9 cursor-pointer items-center gap-1 rounded-2 px-2 text-body-sm font-medium text-[var(--lx-fg-muted)] outline-none transition-colors duration-150',
        'hover:text-[var(--lx-fg)] [&_svg]:transition-transform [&_svg]:duration-150 hover:[&_svg]:translate-x-[3px] rtl:hover:[&_svg]:-translate-x-[3px]',
        className,
      )}
    />
  )
}

/**
 * Choose one of a few: segments inside a 1px outline; the chosen one is a solid pill (`--lx-solid`) with its label.
 * Tabs stay for real tab panels.
 *
 * Keyboard, as a radio group: Tab reaches the chosen segment only (the first when none is chosen); the arrow keys
 * move to the next or previous segment and choose it, wrapping at the ends; Home and End choose the first and last.
 */
export function SegmentedControl<T extends string>({
  label,
  items,
  value,
  onChange,
  fill,
  className,
}: {
  label: string
  items: ReadonlyArray<{ value: T; label: string; title?: string }>
  value: T
  onChange: (value: T) => void
  /** Take the full width with equal segments; where a label wouldn't fit, the segments wrap onto a second row, never inside a label. */
  fill?: boolean
  className?: string
}) {
  const segments = useRef<Array<HTMLButtonElement | null>>([])
  const chosen = items.findIndex((item) => item.value === value)
  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const last = items.length - 1
    const moves: Record<string, number | undefined> = {
      ArrowRight: index === last ? 0 : index + 1,
      ArrowDown: index === last ? 0 : index + 1,
      ArrowLeft: index === 0 ? last : index - 1,
      ArrowUp: index === 0 ? last : index - 1,
      Home: 0,
      End: last,
    }
    const next = moves[event.key]
    if (next === undefined || last < 0) return
    event.preventDefault()
    segments.current[next]?.focus()
    if (items[next].value !== value) onChange(items[next].value)
  }
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className={cn(
        'items-center gap-0.5 border border-[var(--lx-border)] p-0.5',
        fill ? 'flex w-full flex-wrap rounded-5' : 'inline-flex shrink-0 rounded-full',
        className,
      )}
    >
      {items.map((item, index) => {
        const on = index === chosen
        return (
          <button
            key={item.value}
            ref={(el) => { segments.current[index] = el }}
            type="button"
            role="radio"
            aria-checked={on}
            tabIndex={on || (chosen < 0 && index === 0) ? 0 : -1}
            title={item.title}
            onClick={() => onChange(item.value)}
            onKeyDown={(event) => onKeyDown(event, index)}
            className={cn(
              'h-9 cursor-pointer rounded-full px-4 text-body-sm font-medium outline-none transition-colors duration-150',
              fill && 'min-w-fit flex-1 basis-0 whitespace-nowrap',
              on
                ? 'bg-[var(--lx-solid)] text-[var(--lx-on-solid)]'
                : 'text-[var(--lx-fg-muted)] hover:bg-[var(--lx-hover)] hover:text-[var(--lx-fg)]',
            )}
          >
            {item.label}
          </button>
        )
      })}
    </div>
  )
}

export type TagTone = 'neutral' | 'blue' | 'positive' | 'warning' | 'error'

const TAG_TONE: Record<TagTone, string> = {
  neutral: 'bg-[var(--lx-fill)] text-[var(--lx-fg-muted)]',
  blue: 'bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)]',
  positive: 'bg-[var(--lx-success-soft)] text-[var(--lx-success-fg)]',
  warning: 'bg-[var(--lx-warning-soft)] text-[var(--lx-warning-fg)]',
  error: 'bg-[var(--lx-danger-soft)] text-[var(--lx-danger-fg)]',
}

/**
 * A small pill. Neutral by default; the coloured tones are for labels a person chose (a role, a tag they set), not for
 * a state (that is a StatusDot, and a StatusText from Phase 5).
 */
export function TintTag({ tone = 'neutral', className, ...props }: ComponentProps<'span'> & { tone?: TagTone }) {
  return (
    <span
      {...props}
      className={cn(
        'inline-flex h-6 shrink-0 items-center gap-1 whitespace-nowrap rounded-full px-2.5 text-caption font-medium tabular-nums',
        TAG_TONE[tone],
        className,
      )}
    />
  )
}

/** Receipt rows: label left, value right, a hairline between. A value too wide for the row goes under its label. */
export function SoftRows({
  rows,
  className,
}: {
  rows: ReadonlyArray<{ label: ReactNode; value: ReactNode; hint?: ReactNode; key?: string }>
  className?: string
}) {
  return (
    <dl className={cn('m-0 flex flex-col', className)}>
      {rows.map((row, i) => (
        <div
          key={row.key ?? (typeof row.label === 'string' ? row.label : i)}
          className={cn('flex min-h-11 flex-wrap items-center justify-between gap-x-4 gap-y-0.5 py-2', i > 0 && 'border-t border-[var(--lx-border)]')}
        >
          <dt className="min-w-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
            {row.label}
            {row.hint ? <span className="block text-caption text-[var(--lx-fg-muted)]">{row.hint}</span> : null}
          </dt>
          <dd className="m-0 min-w-0 text-right text-body font-semibold tabular-nums [overflow-wrap:anywhere]">{row.value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** A labelled meter: recessed track, blue fill (amber when it is the warning). */
export function SoftMeter({
  label,
  value,
  max,
  display,
  tone = 'blue',
  hint,
}: {
  label: ReactNode
  value: number
  max: number
  display: ReactNode
  tone?: 'blue' | 'warning' | 'muted'
  hint?: ReactNode
}) {
  const ratio = max > 0 ? Math.max(0, Math.min(1, value / max)) : 0
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="min-w-0 truncate text-body-sm text-[var(--lx-fg-muted)]">{label}</span>
        <span className="shrink-0 text-body-sm font-semibold tabular-nums">{display}</span>
      </div>
      <div
        role="meter"
        aria-label={typeof label === 'string' ? label : undefined}
        aria-valuenow={value}
        aria-valuemin={0}
        aria-valuemax={max}
        className="h-2.5 overflow-hidden rounded-full bg-[var(--lx-tray)] shadow-inset"
      >
        <div
          className={cn(
            'h-full rounded-full transition-[width] duration-500 ease-out',
            tone === 'warning' ? 'bg-[var(--lx-warning-fg)]' : tone === 'muted' ? 'bg-[var(--lx-border-strong)]' : 'bg-[var(--lx-solid)]',
          )}
          /* design-allow: style (the meter's value) */ style={{ width: `${ratio * 100}%` }}
        />
      </div>
      {hint ? <span className="text-caption leading-4 text-[var(--lx-fg-muted)]">{hint}</span> : null}
    </div>
  )
}

/** A daily series as a thin blue line over a faint fill. Oldest first. */
export function Sparkline({ data, label, className }: { data: number[]; label: string; className?: string }) {
  const id = `spark-${useId().replaceAll(':', '')}`
  if (data.length < 2) return null
  const max = Math.max(...data)
  const min = Math.min(0, ...data)
  const span = max - min || 1
  const points = data.map((v, i) => [(i / (data.length - 1)) * 100, 34 - ((v - min) / span) * 30] as const)
  const line = points.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(2)},${y.toFixed(2)}`).join(' ')
  return (
    <svg viewBox="0 0 100 36" preserveAspectRatio="none" role="img" aria-label={label} className={cn('h-9 w-full overflow-visible', className)}>
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--lx-solid)" stopOpacity={0.22} />
          <stop offset="100%" stopColor="var(--lx-solid)" stopOpacity={0} />
        </linearGradient>
      </defs>
      <path d={`${line} L100,36 L0,36 Z`} fill={`url(#${id})`} />
      <path d={line} fill="none" stroke="var(--lx-solid)" strokeWidth={2} strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  )
}

/** A key cap: a 1px outline, no lift. */
export function Keycap({ className, ...props }: ComponentProps<'kbd'>) {
  return (
    <kbd
      {...props}
      className={cn(
        'inline-flex h-7 min-w-7 items-center justify-center rounded-1 border border-[var(--lx-border-strong)] px-1.5 font-sans text-label leading-none text-[var(--lx-fg)]',
        className,
      )}
    />
  )
}

/** A grey bar where content will be: the loading state. Use a preset (ListSkeleton, CardSkeleton) where one fits. */
export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden data-lx-part="skeleton" className={cn('animate-pulse rounded-5 bg-[var(--lx-skeleton)]', className)} />
}

/** Row-height bars: the loading state of a list or a table. */
export function ListSkeleton({ rows = 5, label = 'Loading' }: { rows?: number; label?: string }) {
  return (
    <div role="status" aria-busy="true" aria-label={label} className="flex flex-col gap-2">
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-14" />)}
    </div>
  )
}

/** A card's loading state: a title bar and a few lines. */
export function CardSkeleton({ lines = 3, label = 'Loading', className }: { lines?: number; label?: string; className?: string }) {
  return (
    <div role="status" aria-busy="true" aria-label={label} className={cn('flex flex-col gap-3 rounded-5 bg-[var(--lx-surface)] p-[var(--lx-card-padding)] shadow-raised', className)}>
      <Skeleton className="h-5 w-1/3 rounded-full" />
      {Array.from({ length: lines }, (_, i) => <Skeleton key={i} className={cn('h-4 rounded-full', i === lines - 1 ? 'w-2/3' : 'w-full')} />)}
    </div>
  )
}

/* ---------- Page, list, form and state parts (shadcn underneath) ---------- */

/** Whether a node holds a destructive button (`variant="destructive"`): none belongs on the sky panel. */
function holdsDestructive(node: ReactNode): boolean {
  return Children.toArray(node).some(
    (child) => isValidElement<{ variant?: string; children?: ReactNode }>(child) && (child.props.variant === 'destructive' || holdsDestructive(child.props.children)),
  )
}

/**
 * The page title row: back chevron (bare, never in a disc), the title in Fraunces `display`, one quiet line, then the
 * page's controls on the right. In the shell it is drawn into the sky panel's header slot (`PanelTargetContext`), on
 * night colours, with no rule under it; elsewhere it draws in place. Replaces the page's own h1 block and the HeroUI-era
 * top bar's title. A destructive action never sits on the panel (night's danger colour fails there): the page holds it.
 */
export function SoftPageHeader({
  title,
  subtitle,
  actions,
  onBack,
  stamp,
  className,
  claim = true,
}: {
  title: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
  onBack?: () => void
  /** A small status beside the title (a TintTag, a count). */
  stamp?: ReactNode
  className?: string
  /** Tells the shell this page brings its own header (the shell's fallback title steps aside). Only the shell sets it false. */
  claim?: boolean
}) {
  usePageFrameClaim('header', claim)
  const target = useContext(PanelTargetContext)
  const onPanel = target !== undefined
  // In development a destructive action on the panel is refused, so it never ships: the page holds it.
  if (import.meta.env.DEV && onPanel && holdsDestructive(actions)) {
    throw new Error('SoftPageHeader: a destructive action does not belong on the sky panel; move it into the page body.')
  }
  const header = (
    <header className={cn('flex w-full flex-wrap items-end justify-between gap-x-6 gap-y-3', className)}>
      <div className="flex min-w-0 items-start gap-1.5">
        {onBack ? (
          <button
            type="button"
            onClick={onBack}
            aria-label="Go back"
            className="-ms-2 mt-1 grid size-9 shrink-0 cursor-pointer place-items-center rounded-full text-[var(--lx-fg)] outline-none hover:bg-[var(--lx-hover)]"
          >
            <svg aria-hidden viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
              <path d="m15 18-6-6 6-6" />
            </svg>
          </button>
        ) : null}
        <div className="min-w-0">
          <div className="flex min-w-0 items-center gap-2.5">
            <h1 className="m-0 font-display text-display text-balance text-[var(--lx-fg)]">{title}</h1>
            {stamp}
          </div>
          {subtitle ? <p className="m-0 mt-1 text-body text-pretty text-[var(--lx-site-lede)]">{subtitle}</p> : null}
        </div>
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2 max-md:w-full print:hidden">{actions}</div> : null}
    </header>
  )
  // In the shell the header waits for the panel's slot, so its actions mount once, in place.
  if (target === undefined) return header
  return target ? createPortal(header, target) : null
}

/** The standard page body: flat canvas, page padding, 28px between sections. */
export function SoftPage({ className, ...props }: ComponentProps<'div'>) {
  usePageFrameClaim('page')
  return <SoftScope {...props} className={cn('soft-skin flex min-h-full flex-col gap-7 px-4 pb-10 pt-4 md:px-6 md:pt-5', className)} />
}

/** A navigation or settings row: leading tile, title, subtitle, then detail text, a control or a chevron. */
export function SoftListRow({
  title,
  subtitle,
  leading,
  detail,
  trailing,
  onClick,
  href,
  selected,
  destructive,
  stack,
  className,
}: {
  title: ReactNode
  subtitle?: ReactNode
  /** An icon (drawn on a neutral disc) or any node. */
  leading?: ReactNode
  detail?: ReactNode
  trailing?: ReactNode
  /** Where the row is too narrow for the title and the action side by side, the action moves under the title and the title wraps instead of cutting off. */
  stack?: boolean
  onClick?: () => void
  href?: string
  selected?: boolean
  destructive?: boolean
  className?: string
}) {
  const text = (
    <span className={cn('min-w-0 flex-1', stack && 'min-w-[9rem]')}>
      <span className={cn('block text-body font-medium leading-5', stack ? 'break-words' : 'truncate', destructive && 'text-[var(--lx-danger-fg)]')}>{title}</span>
      {subtitle ? <span className="mt-0.5 block text-label leading-5 text-[var(--lx-fg-muted)]">{subtitle}</span> : null}
    </span>
  )
  const body = (
    <>
      {leading ? (
        <span
          aria-hidden
          className={cn(
            'grid size-9 shrink-0 place-items-center rounded-full [&_svg]:size-[18px]',
            selected ? 'bg-[var(--lx-solid)] text-[var(--lx-on-solid)]' : destructive ? 'bg-[var(--lx-danger-soft)] text-[var(--lx-danger-fg)]' : 'bg-[var(--lx-fill)] text-[var(--lx-fg)]',
          )}
        >
          {leading}
        </span>
      ) : null}
      {stack ? (
        <span className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-2">
          {text}
          {detail ? <span className="shrink-0 text-body-sm tabular-nums text-[var(--lx-fg-muted)]">{detail}</span> : null}
          {trailing}
        </span>
      ) : (
        <>
          {text}
          {detail ? <span className="shrink-0 text-body-sm tabular-nums text-[var(--lx-fg-muted)]">{detail}</span> : null}
          {trailing}
        </>
      )}
      {(onClick || href) && !trailing ? (
        <svg aria-hidden viewBox="0 0 24 24" className="size-4 shrink-0 text-[var(--lx-fg-muted)]" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
          <path d="m9 18 6-6-6-6" />
        </svg>
      ) : null}
    </>
  )
  const cls = cn(
    'flex min-h-14 w-full items-center gap-3 py-2.5 text-left',
    // A row you can open keeps a hover fill (a target you can see), so its content sits 8px inside the rules.
    (onClick || href) && 'cursor-pointer rounded-2 px-2 outline-none hover:bg-[var(--lx-hover)]',
    className,
  )
  if (href) return <a href={href} className={cls}>{body}</a>
  if (onClick) return <button type="button" onClick={onClick} className={cls}>{body}</button>
  return <div className={cls}>{body}</div>
}

/** Rows on the page ground, split by 1px rules: no card, no tray. */
export function SoftList({ className, children, ...props }: ComponentProps<'div'>) {
  return (
    <div
      {...props}
      className={cn('flex flex-col [&>*+*]:border-t [&>*+*]:border-[var(--lx-border)]', className)}
    >
      {children}
    </div>
  )
}

export type NoticeTone = 'info' | 'positive' | 'warning' | 'error'

/** The leading rule and the icon take the status colour; the words stay on the ground. */
const NOTICE_TONE: Record<NoticeTone, string> = {
  info: 'border-[var(--lx-info-fg)] text-[var(--lx-info-fg)]',
  positive: 'border-[var(--lx-success-fg)] text-[var(--lx-success-fg)]',
  warning: 'border-[var(--lx-warning-fg)] text-[var(--lx-warning-fg)]',
  error: 'border-[var(--lx-danger-fg)] text-[var(--lx-danger-fg)]',
}

/**
 * A status or a gate: a 2px leading rule in the status colour, one title, one line on the page ground, and the way
 * out on the right. Replaces HeroUI Alert. A blocking state is `error` with an action, never a muted caption.
 */
export function Notice({
  tone = 'info',
  title,
  children,
  action,
  icon,
  className,
}: {
  tone?: NoticeTone
  title?: ReactNode
  children?: ReactNode
  action?: ReactNode
  icon?: ReactNode
  className?: string
}) {
  return (
    // A title-only notice is one line: centre it on the action instead of hanging it from the top.
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={cn('flex gap-3 border-s-2 py-1 ps-4', children ? 'items-start' : 'items-center', NOTICE_TONE[tone], className)}
    >
      {icon ? <span aria-hidden className={cn('shrink-0 [&_svg]:size-5', children && 'mt-0.5')}>{icon}</span> : null}
      <div className="min-w-0 flex-1 text-[var(--lx-fg)]">
        {title ? <p className="m-0 text-body font-semibold leading-5">{title}</p> : null}
        {children ? <div className={cn('text-body-sm leading-5 text-[var(--lx-fg-muted)]', title && 'mt-0.5')}>{children}</div> : null}
      </div>
      {action ? <div className="flex shrink-0 items-center gap-2">{action}</div> : null}
    </div>
  )
}

/** A coloured dot with its word. Replaces HeroUI Chip used as a state. */
export function StatusDot({ tone = 'neutral', label, className }: { tone?: TagTone; label: ReactNode; className?: string }) {
  const dot = {
    neutral: 'bg-[var(--lx-border-strong)]',
    blue: 'bg-[var(--lx-solid)]',
    positive: 'bg-[var(--lx-success-fg)]',
    warning: 'bg-[var(--lx-warning-fg)]',
    error: 'bg-[var(--lx-danger-fg)]',
  }[tone]
  return (
    <span className={cn('inline-flex items-center gap-1.5 text-body-sm text-[var(--lx-fg-muted)]', className)}>
      <span aria-hidden className={cn('size-2 shrink-0 rounded-full', dot)} />
      {label}
    </span>
  )
}

export type StatusTone = 'neutral' | 'danger' | 'warning' | 'success' | 'info'

const STATUS_TONE: Record<StatusTone, string> = {
  neutral: 'text-[var(--lx-fg-muted)]',
  danger: 'text-[var(--lx-danger-fg)]',
  warning: 'text-[var(--lx-warning-fg)]',
  success: 'text-[var(--lx-success-fg)]',
  info: 'text-[var(--lx-accent-fg)]',
}

/** How a `StatusDot` tone becomes a `StatusText` tone: the normal state is neutral, only the exception is coloured. */
export const STATUS_TONE_FROM_DOT: Record<TagTone, StatusTone> = {
  neutral: 'neutral',
  positive: 'neutral',
  warning: 'warning',
  error: 'danger',
  blue: 'info',
}

/** A state as a word in a status colour, with no dot. Colour only the exception; the word carries the meaning. */
export function StatusText({ tone = 'neutral', className, children }: { tone?: StatusTone; className?: string; children: ReactNode }) {
  return (
    <span data-tone={tone} className={cn('text-body-sm', STATUS_TONE[tone], className)}>
      {children}
    </span>
  )
}

export type RowAction = {
  label: string
  onSelect: () => void
  /** Whether the viewer may use it: the screen's own permission check. A false one is not drawn. */
  allowed: boolean
  /** Goes last in the menu, after a separator, in the danger colour. */
  destructive?: boolean
}

/**
 * A row's actions behind their permission checks. Two or more allowed: one icon button (named "Actions for {label}")
 * opening a menu, the destructive items last after a separator. One allowed: a labelled TextAction, so a single
 * action never hides behind a menu. None: nothing.
 */
export function RowActions({ label, actions, className, qualifySingle = false }: {
  label: string
  actions: RowAction[]
  className?: string
  /** One allowed action: name it "{action} {label}" for assistive technology, for a screen where several rows would
   * otherwise share the name ("Revoke"). The visible word stays the action's. */
  qualifySingle?: boolean
}) {
  const allowed = actions.filter((a) => a.allowed)
  if (allowed.length === 0) return null
  if (allowed.length === 1) {
    const only = allowed[0]
    return (
      <TextAction className={className} onClick={only.onSelect} aria-label={qualifySingle ? `${only.label} ${label}` : undefined}>
        {only.label}
      </TextAction>
    )
  }
  const plain = allowed.filter((a) => !a.destructive)
  const destructive = allowed.filter((a) => a.destructive)
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        aria-label={`Actions for ${label}`}
        className={cn(
          'inline-flex size-6 shrink-0 cursor-pointer items-center justify-center rounded-2 text-[var(--lx-fg-muted)] outline-none transition-colors duration-150 hover:text-[var(--lx-fg)]',
          className,
        )}
      >
        <Ellipsis aria-hidden className="size-4" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto min-w-44">
        {plain.map((a) => (
          <DropdownMenuItem key={a.label} onClick={a.onSelect}>{a.label}</DropdownMenuItem>
        ))}
        {plain.length > 0 && destructive.length > 0 ? <DropdownMenuSeparator /> : null}
        {destructive.map((a) => (
          <DropdownMenuItem key={a.label} variant="destructive" onClick={a.onSelect}>{a.label}</DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/**
 * Nothing here yet: a title, one line of what this place holds, and the one action that fills it. Never repeats the
 * control above it, and draws no picture: every console and account page already has the sky panel's moon.
 */
export function EmptyState({ title, children, action, compact = false, className }: {
  title: ReactNode
  children?: ReactNode
  action?: ReactNode
  /** Inside a list, a card or a field: less room, and the title in the sans at body size. */
  compact?: boolean
  className?: string
}) {
  return (
    <div
      data-lx-part="empty"
      className={cn('flex flex-col items-center gap-1.5 text-center', compact ? 'px-4 py-4' : 'px-6 py-10', className)}
    >
      <p className={cn('m-0', compact ? 'text-body font-medium' : 'font-display text-title')}>{title}</p>
      {children ? <p className="m-0 max-w-md text-body-sm text-[var(--lx-fg-muted)]">{children}</p> : null}
      {action ? <div className="mt-3 flex flex-wrap justify-center gap-2">{action}</div> : null}
    </div>
  )
}

/** @deprecated Use `EmptyState`; kept for one release. */
export const SoftEmpty = EmptyState

/**
 * A labelled form field: label, the control, then help or the error. Wraps any shadcn control
 * (Input, Textarea, Select). Replaces HeroUI TextField label and description rows.
 */
export function SoftField({
  label,
  htmlFor,
  help,
  error,
  required,
  children,
  className,
}: {
  label: ReactNode
  htmlFor?: string
  help?: ReactNode
  error?: ReactNode
  required?: boolean
  children: ReactNode
  className?: string
}) {
  // The help or the error is linked to the control (aria-describedby), and an error marks it invalid.
  const noteId = useId()
  const note = error ? `${noteId}-error` : help ? `${noteId}-help` : undefined
  const control = isValidElement<{ 'aria-describedby'?: string; 'aria-invalid'?: boolean }>(children) && note
    ? cloneElement(children, {
        'aria-describedby': [children.props['aria-describedby'], note].filter(Boolean).join(' '),
        ...(error ? { 'aria-invalid': true } : {}),
      })
    : children
  return (
    <div data-lx-part="field" data-lx-state={error ? 'error' : undefined} className={cn('flex min-w-0 flex-col gap-1.5', className)}>
      <label htmlFor={htmlFor} data-lx-part="label" className="text-body-sm font-medium leading-5 text-[var(--lx-fg)]">
        {label}
        {required ? <span className="text-[var(--lx-danger-fg)]"> *</span> : null}
      </label>
      {control}
      {error ? (
        <ErrorMessage inline id={note} error={error} />
      ) : help ? (
        <p id={note} data-lx-part="hint" className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">{help}</p>
      ) : null}
    </div>
  )
}
