import { useEffect, useState, type ReactNode } from 'react'
import type { NavTab, NavTabId } from './nav'
import { cn } from '@/lib/utils'
import { TabsContent, TabsIndicator, TabsList, TabsTrigger } from '@/components/shadcn/tabs'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/shadcn/tooltip'

/** The tab the sidebar shows, the one it is leaving (kept for the exit) and the way the person went. */
export type NavTabState = { tab: NavTabId; leaving: NavTabId | null; dir: 1 | -1; moved: boolean }

/**
 * Which tab's list the sidebar shows. It follows the route: when the path changes the tab resets to the path's tab
 * (`routeTab`; a path in no section keeps the tab as it is). Clicking a tab only switches the list.
 */
export function useNavTab(tabs: NavTab[], routeTab: NavTabId | null, pathname: string) {
  const first = tabs[0]?.id ?? 'you'
  const [state, setState] = useState<NavTabState>({ tab: routeTab ?? first, leaving: null, dir: 1, moved: false })
  const order = tabs.map((t) => t.id)
  // The shown tab must be one the strip has (a role that loses a tab while signed in falls back to the first).
  const shown = order.includes(state.tab) ? state.tab : first

  const select = (next: NavTabId) =>
    setState((s) => {
      const from = order.includes(s.tab) ? s.tab : first
      if (next === from) return s
      return { tab: next, leaving: from, dir: order.indexOf(next) > order.indexOf(from) ? 1 : -1, moved: true }
    })

  // A new path resets the tab: a state change on a new path, made while rendering.
  const [seen, setSeen] = useState(pathname)
  if (pathname !== seen) {
    setSeen(pathname)
    if (routeTab) select(routeTab)
  }

  // The leaving list goes when its exit animation ends; this timer is the fallback where none runs.
  const leaving = state.leaving
  useEffect(() => {
    if (!leaving) return
    const t = window.setTimeout(() => setState((s) => (s.leaving === leaving ? { ...s, leaving: null } : s)), 400)
    return () => window.clearTimeout(t)
  }, [leaving, state.tab])
  const done = () => setState((s) => (s.leaving ? { ...s, leaving: null } : s))

  return { state: { ...state, tab: shown }, select, done }
}

/**
 * The strip of tabs under the logo: the current tab is a pill with its icon and name, the others are icon buttons
 * with a tooltip. Base UI moves the pill (the indicator) between them; arrow keys move focus, Enter or Space picks.
 */
export function NavTabStrip({ tabs, current }: { tabs: NavTab[]; current: NavTabId }) {
  return (
    <TabsList
      aria-label="Sidebar sections"
      className="relative flex h-9! w-full justify-start gap-1 border-b-0! bg-transparent"
    >
      <TabsIndicator className="rounded-full bg-[var(--lx-fill)] ring-1 ring-[var(--lx-border)] transition-[left,top,width,height] duration-(--lx-duration-base) ease-(--lx-ease-out)" />
      {tabs.map((t) => (
        <NavTabButton key={t.id} tab={t} active={t.id === current} />
      ))}
    </TabsList>
  )
}

function NavTabButton({ tab, active }: { tab: NavTab; active: boolean }) {
  const Icon = tab.icon
  // The tooltip is switched off on the current tab (its name is on it) rather than removed, so the button keeps its
  // place in the tree and its focus when it becomes the current one.
  return (
    <Tooltip disabled={active}>
      <TooltipTrigger
        render={
          <TabsTrigger
            value={tab.id}
            aria-label={tab.label}
            className="group/tab relative z-10 h-9 w-10 flex-none rounded-full px-0 text-[var(--lx-fg-muted)] after:hidden hover:bg-[var(--lx-hover)] data-active:flex-1 data-active:bg-transparent data-active:px-3 data-active:text-[var(--lx-fg)] data-active:hover:bg-transparent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--lx-ring)]"
          />
        }
      >
        <Icon aria-hidden />
        <span className="hidden animate-fade-in truncate group-data-active/tab:inline">{tab.label}</span>
      </TooltipTrigger>
      <TooltipContent side="bottom">{tab.label}</TooltipContent>
    </Tooltip>
  )
}

/**
 * The list of the current tab. A switch fades the new list in with a small slide from the side the tab is on, and
 * the old one out the other way, in `--lx-duration-exit`; both sit in one grid cell while they overlap. The old list is
 * an inert, hidden-from-assistive-tech copy.
 */
export function NavStage({ state, onDone, children }: { state: NavTabState; onDone: () => void; children: (tab: NavTabId) => ReactNode }) {
  return (
    <div data-slot="nav-stage" data-dir={state.dir} className="grid overflow-x-hidden">
      {state.leaving ? (
        <div
          key={`out-${state.leaving}`}
          inert
          aria-hidden
          data-slot="nav-list"
          data-phase="exit"
          className="pointer-events-none col-start-1 row-start-1"
          onAnimationEnd={(e) => e.target === e.currentTarget && onDone()}
        >
          {children(state.leaving)}
        </div>
      ) : null}
      <TabsContent
        key={state.tab}
        value={state.tab}
        tabIndex={-1}
        data-slot="nav-list"
        data-phase={state.moved ? 'enter' : undefined}
        className={cn('col-start-1 row-start-1 text-body')}
      >
        {children(state.tab)}
      </TabsContent>
    </div>
  )
}
