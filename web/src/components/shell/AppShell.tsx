import { Fragment, useState, type ReactNode } from 'react'
import { Link, useLocation } from 'react-router'
import { AppSidebar } from '@/components/Sidebar'
import { pageTrail } from './nav'
import {
  Breadcrumb, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator,
} from '@/components/shadcn/breadcrumb'
import { Separator } from '@/components/shadcn/separator'
import { SidebarInset, SidebarProvider, SidebarTrigger } from '@/components/shadcn/sidebar'
import { PageFrame } from './page-frame'
import '@/styles/shell-fonts.css'

/**
 * The signed-in shell (shadcn's sidebar-08 layout): the sidebar on the page ground, and the page on an inset panel. The
 * bar with the sidebar toggle and the breadcrumb is the page frame's first child (it scrolls under the sky panel).
 * The sidebar starts hidden below 1024px so a 768px window keeps its width for the page; below 768px it is a sheet. Guards stay in App.tsx.
 */
function Shell({ area, title, width, children }: { area: string; title: string; width: 'console' | 'account'; children: ReactNode }) {
  const [defaultOpen] = useState(() => !window.matchMedia('(max-width: 1023px)').matches)
  const { pathname } = useLocation()
  const trail = pageTrail(pathname, area, title)
  return (
    <SidebarProvider defaultOpen={defaultOpen} className="h-svh overflow-hidden text-[var(--lx-fg)]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-50 focus:rounded-full focus:bg-[var(--lx-surface)] focus:px-4 focus:py-2 focus:text-body-sm focus:font-semibold focus:shadow-raised"
      >
        Skip to content
      </a>
      <AppSidebar />
      {/* The panel's dotted edge takes the inset's own ground: set here, outside the panel's `dark` wrapper, so the variable carries the page theme's surface. */}
      <SidebarInset className="min-h-0 min-w-0 overflow-hidden [--lx-sky-edge:var(--lx-surface)]">
        <PageFrame
          title={title}
          width={width}
          bar={
            <>
              <SidebarTrigger className="-ml-1 text-[var(--lx-fg-muted)]" />
              <Separator orientation="vertical" className="mr-2 data-vertical:h-4 data-vertical:self-center" />
              <Breadcrumb className="min-w-0">
                <BreadcrumbList className="flex-nowrap">
                  {trail.map((crumb, i) => {
                    const last = i === trail.length - 1
                    return (
                      <Fragment key={`${i}-${crumb.label}`}>
                        {i > 0 ? <BreadcrumbSeparator className="hidden md:block" /> : null}
                        <BreadcrumbItem className={last ? 'min-w-0' : 'hidden md:inline-flex'}>
                          {last ? (
                            <BreadcrumbPage className="truncate">{crumb.label}</BreadcrumbPage>
                          ) : crumb.href ? (
                            <BreadcrumbLink render={<Link to={crumb.href} />}>{crumb.label}</BreadcrumbLink>
                          ) : (
                            <span>{crumb.label}</span>
                          )}
                        </BreadcrumbItem>
                      </Fragment>
                    )
                  })}
                </BreadcrumbList>
              </Breadcrumb>
            </>
          }
        >
          {children}
        </PageFrame>
      </SidebarInset>
    </SidebarProvider>
  )
}

/** An admin console page: a wide frame (1200). */
export function ConsoleLayout({ title, children }: { title: string; children: ReactNode }) {
  return <Shell area="Admin console" title={title} width="console">{children}</Shell>
}

/** An account page: one column (880). */
export function AccountLayout({ title, children }: { title: string; children: ReactNode }) {
  return <Shell area="Your account" title={title} width="account">{children}</Shell>
}
