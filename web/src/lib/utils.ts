import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs))

export const fmt = {
  date: (d: string) => new Date(d).toLocaleDateString('en-IN', {
    day: 'numeric', month: 'short', year: 'numeric',
  }),
  datetime: (d: string) => new Date(d).toLocaleString('en-IN', {
    day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
  }),
  relative: (d: string) => {
    const diff = Date.now() - new Date(d).getTime()
    const mins = Math.floor(diff / 60000)
    if (mins < 1) return 'just now'
    if (mins < 60) return `${mins}m ago`
    const hrs = Math.floor(mins / 60)
    if (hrs < 24) return `${hrs}h ago`
    return `${Math.floor(hrs / 24)}d ago`
  },
  number: (n: number) => n.toLocaleString('en-IN'),
  percent: (n: number) => `${Math.round(n)}%`,
}

export const statusColor = (status: string) => ({
  active: 'text-success-soft-foreground bg-success-soft',
  approved: 'text-success-soft-foreground bg-success-soft',
  suspended: 'text-danger-soft-foreground bg-danger-soft',
  rejected: 'text-danger-soft-foreground bg-danger-soft',
  pending: 'text-warning-soft-foreground bg-warning-soft',
  locked: 'text-danger-soft-foreground bg-danger-soft',
}[status] ?? 'text-muted bg-default')
