import { useState, type ReactNode } from 'react'
import { Sidebar } from '@/components/Sidebar'
import { Topbar } from '@/components/Topbar'
import { PageFrame } from './page-frame'

/**
 * The signed-in shell: sidebar, top bar, page frame, on the flat canvas. The sidebar opens collapsed below 1024px
 * so a 768px window keeps its width for the page. Guards stay in App.tsx.
 */
function Shell({ area, title, width, children }: { area: string; title: string; width: 'console' | 'account'; children: ReactNode }) {
  const [collapsed, setCollapsed] = useState(() => window.matchMedia('(max-width: 1023px)').matches)
  return (
    <div className="flex h-screen overflow-hidden bg-[var(--surface-canvas)] text-[var(--soft-ink)]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-50 focus:rounded-full focus:bg-[var(--surface-raised)] focus:px-4 focus:py-2 focus:text-[14px] focus:font-semibold focus:shadow-[var(--shadow-raised)]"
      >
        Skip to content
      </a>
      <Sidebar collapsed={collapsed} onToggle={() => setCollapsed((c) => !c)} />
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <Topbar area={area} />
        <PageFrame title={title} width={width}>{children}</PageFrame>
      </div>
    </div>
  )
}

/** An admin console page: a wide frame (1200). */
export function ConsoleLayout({ title, children }: { title: string; children: ReactNode }) {
  return <Shell area="Admin console" title={title} width="console">{children}</Shell>
}

/** An account page: one column (880), as the website's account pages. */
export function AccountLayout({ title, children }: { title: string; children: ReactNode }) {
  return <Shell area="Your account" title={title} width="account">{children}</Shell>
}
