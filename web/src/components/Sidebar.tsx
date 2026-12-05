import { useMemo, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { ChevronRight, ChevronsUpDown, LogOut, UserCircle } from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { useColorMode, colorModeLabel, type ColorMode } from '@/lib/color-mode'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { moonPhase } from '@/lib/moon'
import { cn } from '@/lib/utils'
import { Logo } from './Logo'
import { HalftoneMoon } from '@/components/art/HalftoneMoon'
import { EnvironmentBadge } from '@/components/shell/EnvironmentBadge'
import { findNavPage, navSections, visibleNavSections } from '@/components/shell/nav'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/shadcn/collapsible'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup,
  DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/shadcn/dropdown-menu'
import {
  Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupLabel, SidebarHeader, SidebarMenu,
  SidebarMenuButton, SidebarMenuItem, SidebarMenuSub, SidebarMenuSubButton, SidebarMenuSubItem, useSidebar,
} from '@/components/shadcn/sidebar'

/**
 * The console and account navigation (shadcn's sidebar-08 layout): the deployment's logo and environment at the
 * top, a collapsible section per area with its pages under it, and the account menu at the bottom. The section
 * holding the current page opens by itself; the others stay as the person left them.
 */
export function AppSidebar() {
  const { pathname } = useLocation()
  const [{ isConsoleMember, user }] = useAuth()
  const capabilities = useConsoleCapabilities(isConsoleMember)
  const { isMobile, setOpenMobile } = useSidebar()
  const sections = visibleNavSections(navSections, isConsoleMember, user?.role, capabilities)
  const current = findNavPage(sections, pathname)
  const currentSection = current?.section.label

  const [open, setOpen] = useState<Set<string>>(() => new Set(currentSection ? [currentSection] : []))
  // Opening the current page's section on navigation is a state change on a new path, made while rendering.
  const [seen, setSeen] = useState(currentSection)
  if (currentSection !== seen) {
    setSeen(currentSection)
    if (currentSection && !open.has(currentSection)) setOpen(new Set(open).add(currentSection))
  }
  const toggle = (label: string, next: boolean) =>
    setOpen((prev) => {
      const s = new Set(prev)
      if (next) s.add(label)
      else s.delete(label)
      return s
    })

  const groups = [
    { label: 'Console', sections: sections.filter((s) => s.admin) },
    { label: 'Account', sections: sections.filter((s) => !s.admin) },
  ].filter((g) => g.sections.length > 0)

  return (
    <Sidebar variant="inset">
      <SidebarHeader className="flex-row flex-wrap items-center justify-between gap-2 px-3 pt-4 pb-2">
        <Logo size="sm" />
        <EnvironmentBadge />
      </SidebarHeader>

      <SidebarContent>
        <nav aria-label="Main">
          {groups.map((group) => (
            <SidebarGroup key={group.label}>
              {groups.length > 1 ? <SidebarGroupLabel className="text-[var(--lx-fg-subtle)]">{group.label}</SidebarGroupLabel> : null}
              <SidebarMenu>
                {group.sections.map((section) => {
                  const Icon = section.icon
                  const holdsCurrent = section.label === currentSection
                  return (
                    <Collapsible
                      key={section.label}
                      open={open.has(section.label)}
                      onOpenChange={(next) => toggle(section.label, next)}
                      render={<SidebarMenuItem />}
                    >
                      <CollapsibleTrigger render={<SidebarMenuButton className={cn(holdsCurrent && 'text-sidebar-accent-foreground [&_svg:first-child]:text-[var(--lx-lit)]')} />}>
                        <Icon aria-hidden />
                        <span>{section.label}</span>
                        <ChevronRight
                          aria-hidden
                          className="ml-auto transition-transform duration-200 group-data-panel-open/menu-button:rotate-90"
                        />
                      </CollapsibleTrigger>
                      <CollapsibleContent>
                        <SidebarMenuSub>
                          {section.items.map((item) => {
                            const active = current?.item.href === item.href
                            return (
                              <SidebarMenuSubItem key={item.href}>
                                <SidebarMenuSubButton
                                  isActive={active}
                                  aria-current={active ? 'page' : undefined}
                                  className="data-active:bg-[color-mix(in_srgb,var(--lx-lit)_10%,transparent)]"
                                  render={<Link to={item.href} onClick={() => isMobile && setOpenMobile(false)} />}
                                >
                                  {/* The current page's gold mark: a 5px dot before its name, over a wash of the lit colour. */}
                                  <span aria-hidden className={cn('size-1.25 shrink-0 rounded-full', active ? 'bg-[var(--lx-lit)]' : 'bg-transparent')} />
                                  <span>{item.label}</span>
                                </SidebarMenuSubButton>
                              </SidebarMenuSubItem>
                            )
                          })}
                        </SidebarMenuSub>
                      </CollapsibleContent>
                    </Collapsible>
                  )
                })}
              </SidebarMenu>
            </SidebarGroup>
          ))}
        </nav>
      </SidebarContent>

      <SidebarFooter>
        <PhaseLine />
        <NavUser />
      </SidebarFooter>
    </Sidebar>
  )
}

/** Tonight's moon in one quiet line above the account menu. Plain text, not a control; the moon is decoration. */
function PhaseLine() {
  const phase = useMemo(() => moonPhase(new Date()), [])
  return (
    <p className="m-0 flex items-center gap-2 px-2 text-caption text-[var(--lx-fg-muted)] group-data-[collapsible=icon]:hidden">
      <HalftoneMoon lit={phase.lit} waxing={phase.waxing} cell={14} className="size-5 shrink-0" />
      <span>{phase.name} tonight</span>
    </p>
  )
}

/** The signed-in account, and its menu: the account pages, the colour mode and sign-out. */
function NavUser() {
  const [{ user }, { logout }] = useAuth()
  const { isMobile, setOpenMobile } = useSidebar()
  const { mode, setMode } = useColorMode()
  const navigate = useNavigate()

  const initials =
    user?.name?.[0]?.toUpperCase() ?? user?.email?.[0]?.toUpperCase() ?? user?.phone?.replace(/\D/g, '').slice(-1) ?? 'U'
  const displayName = user?.name || user?.email?.split('@')[0] || user?.phone || 'Your account'
  const go = (href: string) => {
    if (isMobile) setOpenMobile(false)
    navigate(href)
  }

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger
            render={<SidebarMenuButton size="lg" className="data-popup-open:bg-sidebar-accent data-popup-open:text-sidebar-accent-foreground" />}
          >
            <span
              aria-hidden
              className="flex size-8 shrink-0 items-center justify-center rounded-full bg-[var(--lx-fill)] text-body-sm font-medium text-[var(--lx-fg)]"
            >
              {initials}
            </span>
            <span className="grid min-w-0 flex-1 text-left leading-tight">
              <span className="truncate text-body-sm font-semibold text-[var(--lx-fg)]">{displayName}</span>
              {user?.email ? <span className="truncate text-caption font-normal text-[var(--lx-fg-muted)]">{user.email}</span> : null}
            </span>
            <ChevronsUpDown aria-hidden className="ml-auto" />
          </DropdownMenuTrigger>
          <DropdownMenuContent side={isMobile ? 'bottom' : 'right'} align="end" sideOffset={8} className="w-60">
            <DropdownMenuGroup>
              <DropdownMenuLabel className="truncate">{user?.email || displayName}</DropdownMenuLabel>
              <DropdownMenuItem onClick={() => go('/account/profile')}>
                <UserCircle aria-hidden />
                Your account
              </DropdownMenuItem>
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            <DropdownMenuGroup>
              <DropdownMenuLabel>Colour mode</DropdownMenuLabel>
              <DropdownMenuRadioGroup value={mode} onValueChange={(v) => setMode(v as ColorMode)}>
                {(['system', 'light', 'dark'] as const).map((m) => (
                  <DropdownMenuRadioItem key={m} value={m}>
                    {colorModeLabel[m]}
                  </DropdownMenuRadioItem>
                ))}
              </DropdownMenuRadioGroup>
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => void logout()}>
              <LogOut aria-hidden />
              Sign out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
