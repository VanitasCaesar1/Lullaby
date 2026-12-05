import { Button as ButtonPrimitive } from "@base-ui/react/button"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"
import { Spinner } from "@/components/shadcn/spinner"

const buttonVariants = cva(
  "group/button inline-flex shrink-0 items-center justify-center rounded-full border border-transparent bg-clip-padding text-sm font-medium whitespace-nowrap transition-all outline-none select-none active:not-aria-[haspopup]:translate-y-px disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default: "bg-[var(--lx-primary)] text-[var(--lx-on-primary)] hover:bg-[var(--lx-primary-hover)]",
        outline:
          "border-[var(--lx-border-strong)] bg-transparent text-foreground hover:bg-[var(--lx-hover)] aria-expanded:bg-[var(--lx-hover)]",
        secondary:
          "border-[var(--lx-border-strong)] bg-transparent text-secondary-foreground hover:bg-[var(--lx-hover)] aria-expanded:bg-[var(--lx-hover)] aria-expanded:text-secondary-foreground",
        ghost:
          "hover:bg-fill-hover hover:text-foreground aria-expanded:bg-fill-hover aria-expanded:text-foreground",
        destructive:
          "bg-[var(--lx-danger-soft)] text-[var(--lx-danger-fg)] hover:bg-[color-mix(in_srgb,var(--lx-danger-soft),var(--lx-danger-fg)_14%)] ",
        link: "text-[var(--lx-accent-fg)] underline-offset-4 hover:underline",
      },
      size: {
        default:
          "h-(--size-element-md) gap-2 px-5 has-data-[icon=inline-end]:pr-4 has-data-[icon=inline-start]:pl-4",
        xs: "h-8 gap-1 px-3 text-xs has-data-[icon=inline-end]:pr-2.5 has-data-[icon=inline-start]:pl-2.5 [&_svg:not([class*='size-'])]:size-3",
        sm: "h-(--size-element-sm) gap-1.5 px-4 has-data-[icon=inline-end]:pr-3 has-data-[icon=inline-start]:pl-3 [&_svg:not([class*='size-'])]:size-3.5",
        lg: "h-(--size-element-lg) gap-2 px-6 has-data-[icon=inline-end]:pr-5 has-data-[icon=inline-start]:pl-5",
        icon: "size-(--size-element-md)",
        "icon-xs": "size-8 [&_svg:not([class*='size-'])]:size-3",
        "icon-sm": "size-(--size-element-sm)",
        "icon-lg": "size-(--size-element-lg)",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

/** The part API's name for each variant (`data-lx-variant`, docs/designs/design-system.md section 6). */
const LX_VARIANT = {
  default: "primary",
  outline: "secondary",
  secondary: "secondary",
  destructive: "secondary",
  ghost: "ghost",
  link: "link",
} as const

/**
 * `loading`: the request this button started is running. The button is disabled and busy, a spinner takes the place
 * of its icon, and the label stays the same (so the button keeps its width).
 *
 * Every button carries the hosted card's part API: `data-lx-part="button"`, `data-lx-variant` (primary, secondary,
 * ghost or link) and `data-lx-state` (loading or disabled). Only the hosted pages load an operator's CSS.
 */
function Button({
  className,
  variant = "default",
  size = "default",
  loading = false,
  disabled,
  children,
  ...props
}: ButtonPrimitive.Props & VariantProps<typeof buttonVariants> & { loading?: boolean }) {
  return (
    <ButtonPrimitive
      data-slot="button"
      data-variant={variant}
      data-size={size}
      data-lx-part="button"
      data-lx-variant={LX_VARIANT[variant ?? "default"]}
      data-lx-state={loading ? "loading" : disabled ? "disabled" : undefined}
      aria-busy={loading || undefined}
      disabled={disabled || loading}
      className={cn(buttonVariants({ variant, size, className }), loading && "[&>svg:not([data-slot=spinner])]:hidden")}
      {...props}
    >
      {loading ? <Spinner aria-hidden role="presentation" aria-label={undefined} /> : null}
      {children}
    </ButtonPrimitive>
  )
}

export { Button, buttonVariants }

