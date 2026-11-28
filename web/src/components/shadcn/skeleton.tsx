import { cn } from "@/lib/utils"

function Skeleton({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="skeleton"
      className={cn("animate-pulse rounded-4 bg-fill-subtle", className)}
      {...props}
    />
  )
}

export { Skeleton }

