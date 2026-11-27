import * as React from "react"
import { Input as InputPrimitive } from "@base-ui/react/input"
import { cn } from "@/lib/utils"

/** The part API's state of a control: an error once it is marked invalid, else disabled when it is. */
function lxControlState(props: { "aria-invalid"?: React.AriaAttributes["aria-invalid"]; disabled?: boolean }) {
  const invalid = props["aria-invalid"]
  if (invalid && invalid !== "false") return "error"
  return props.disabled ? "disabled" : undefined
}

/** A text field. On the hosted card it is the `input` part (`data-lx-part`, with `data-lx-state`). */
function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <InputPrimitive
      type={type}
      data-slot="input"
      data-lx-part="input"
      data-lx-state={lxControlState(props)}
      className={cn(
        "h-11 w-full min-w-0 rounded-2xl border border-transparent bg-[var(--lx-bg-subtle)] px-3.5 py-1 text-body transition-colors outline-none file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-foreground placeholder:text-muted-foreground disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-sm dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40",
        className
      )}
      {...props}
    />
  )
}

export { Input }
