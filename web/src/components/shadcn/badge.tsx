import { mergeProps } from "@base-ui/react/merge-props"
import { useRender } from "@base-ui/react/use-render"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

const badgeVariants = cva(
  "group/badge inline-flex h-6 w-fit shrink-0 items-center justify-center gap-1 overflow-hidden rounded-full border border-transparent px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap transition-all focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 aria-invalid:border-destructive aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 [&>svg]:pointer-events-none [&>svg]:size-3!",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground [a]:hover:bg-primary/80",
        secondary:
          "bg-secondary text-[var(--text-secondary)] [a]:hover:bg-secondary/80",
        destructive:
          "bg-[var(--c-error-surface)] text-[var(--c-error)] focus-visible:ring-destructive/20 [a]:hover:bg-[color-mix(in_srgb,var(--c-error-surface),var(--c-error)_14%)]",
        // The website's soft state pairs (tokens.css c-*): meaning, never decoration.
        success: "bg-[var(--c-positive-surface)] text-[var(--c-positive)]",
        warning: "bg-[var(--c-warning-surface)] text-[var(--c-warning)]",
        info: "bg-[var(--c-data-surface)] text-[var(--c-data)]",
        outline:
          "border-border text-foreground [a]:hover:bg-fill-subtle [a]:hover:text-muted-foreground",
        ghost:
          "hover:bg-fill-subtle hover:text-muted-foreground dark:hover:bg-fill-subtle/50",
        link: "text-primary-text underline-offset-4 hover:underline",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

function Badge({
  className,
  variant = "default",
  render,
  ...props
}: useRender.ComponentProps<"span"> & VariantProps<typeof badgeVariants>) {
  return useRender({
    defaultTagName: "span",
    props: mergeProps<"span">(
      {
        className: cn(badgeVariants({ variant }), className),
      },
      props
    ),
    render,
    state: {
      slot: "badge",
      variant,
    },
  })
}

export { Badge, badgeVariants }

