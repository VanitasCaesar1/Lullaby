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
import { findNavPage, navSections, sectionsOfTab, tabOfPath, visibleNavSections, visibleNavTabs, type NavSection, type NavTabId } from '@/components/shell/nav'
import { NavStage, NavTabStrip, useNavTab } from '@/components/shell/NavTabs'
import { QuickSearch, QuickSearchButton, useQuickSearchShortcut } from '@/components/shell/QuickSearch'
import { Tabs } from '@/components/shadcn/tabs'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/shadcn/collapsible'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup,
  DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/shadcn/dropdown-menu'
import {
  Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarHeader, SidebarMenu,
  SidebarMenuButton, SidebarMenuItem, SidebarMenuSub, SidebarMenuSubButton, SidebarMenuSubItem, useSidebar,
} from '@/components/shadcn/sidebar'

/**
 * The console and account navigation (shadcn's sidebar-08 layout): the deployment's logo and environment at the
 * top, a strip of tabs (Console, Security, You) and a page search under it, the current tab's pages, and the account
 * menu at the bottom. The tab follows the route; clicking one only switches the list. In the Console and Security
 * tabs the section holding the current page opens by itself; the others stay as the person left them.
 */
export function AppSidebar() {
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const [{ isConsoleMember, user }] = useAuth()
  const capabilities = useConsoleCapabilities(isConsoleMember)
  const { isMobile, setOpenMobile } = useSidebar()
  const sections = visibleNavSections(navSections, isConsoleMember, user?.role, capabilities)
  const current = findNavPage(sections, pathname)
  const currentSection = current?.section.label
  const tabs = visibleNavTabs(sections)
  const { state, select, done } = useNavTab(tabs, tabOfPath(sections, pathname), pathname)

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

  // The page jump lives here, outside the sidebar, so ⌘K still works while the phone sheet is closed.
  const [searching, setSearching] = useState(false)
  useQuickSearchShortcut(searching, setSearching)
  const openSearch = () => {
    if (isMobile) setOpenMobile(false)
    setSearching(true)
  }
  const go = (href: string) => {
    if (isMobile) setOpenMobile(false)
    navigate(href)
  }

  const list = (tab: NavTabId) => {
    const own = sectionsOfTab(sections, tab)
    // The account pages are one plain list; each console tab is a collapsible section per area.
    return tab === 'you' ? (
      <PageList sections={own} currentHref={current?.item.href} />
    ) : (
      <SectionList sections={own} open={open} onToggle={toggle} currentSection={currentSection} currentHref={current?.item.href} />
    )
  }

  return (
    <>
      <Sidebar variant="inset">
        <Tabs value={state.tab} onValueChange={(v) => select(v as NavTabId)} className="contents">
          <SidebarHeader className="flex-row flex-wrap items-center justify-between gap-2 px-3 pt-4 pb-2">
            <Logo size="sm" />
            <EnvironmentBadge />
            <div className="flex basis-full flex-col gap-2 pt-2">
              {/* A person with one tab (an account that is not a console member) gets the list alone. */}
              {tabs.length > 1 ? <NavTabStrip tabs={tabs} current={state.tab} /> : null}
              <QuickSearchButton onClick={openSearch} />
            </div>
          </SidebarHeader>

          <SidebarContent>
            <nav aria-label="Main">
              {tabs.length > 1 ? (
                <NavStage state={state} onDone={done}>{list}</NavStage>
              ) : (
                list(state.tab)
              )}
            </nav>
          </SidebarContent>
        </Tabs>

        <SidebarFooter>
          <PhaseLine />
          <NavUser />
        </SidebarFooter>
      </Sidebar>
      <QuickSearch open={searching} onOpenChange={setSearching} sections={sections} onGo={go} />
    </>
  )
}

/** The active page's gold mark: a 5px dot before its name, over a wash of the lit colour. */
function PageMark({ active }: { active: boolean }) {
  return <span aria-hidden className={cn('size-1.25 shrink-0 rounded-full', active ? 'bg-[var(--lx-lit)]' : 'bg-transparent')} />
}

/** A console tab's list: a collapsible section per area with its pages under it. */
function SectionList({
  sections, open, onToggle, currentSection, currentHref,
}: {
  sections: NavSection[]
  open: Set<string>
  onToggle: (label: string, next: boolean) => void
  currentSection: string | undefined
  currentHref: string | undefined
}) {
  const { isMobile, setOpenMobile } = useSidebar()
  return (
    <SidebarGroup>
      <SidebarMenu>
        {sections.map((section) => {
          const Icon = section.icon
          const holdsCurrent = section.label === currentSection
          return (
            <Collapsible
              key={section.label}
              open={open.has(section.label)}
              onOpenChange={(next) => onToggle(section.label, next)}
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
                    const active = currentHref === item.href
                    return (
                      <SidebarMenuSubItem key={item.href}>
                        <SidebarMenuSubButton
                          isActive={active}
                          aria-current={active ? 'page' : undefined}
                          className="data-active:bg-[color-mix(in_srgb,var(--lx-lit)_10%,transparent)]"
                          render={<Link to={item.href} onClick={() => isMobile && setOpenMobile(false)} />}
                        >
                          <PageMark active={active} />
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
  )
}

/** The You tab's list: the account pages, flat, each with the gold mark when current. */
function PageList({ sections, currentHref }: { sections: NavSection[]; currentHref: string | undefined }) {
  const { isMobile, setOpenMobile } = useSidebar()
  return (
    <SidebarGroup>
      <SidebarMenu>
        {sections.flatMap((section) => section.items).map((item) => {
          const active = currentHref === item.href
          return (
            <SidebarMenuItem key={item.href}>
              <SidebarMenuButton
                isActive={active}
                aria-current={active ? 'page' : undefined}
                className="data-active:bg-[color-mix(in_srgb,var(--lx-lit)_10%,transparent)]"
                render={<Link to={item.href} onClick={() => isMobile && setOpenMobile(false)} />}
              >
                <PageMark active={active} />
                <span>{item.label}</span>
              </SidebarMenuButton>
            </SidebarMenuItem>
          )
        })}
      </SidebarMenu>
    </SidebarGroup>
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
