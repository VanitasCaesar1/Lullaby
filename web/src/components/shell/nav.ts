import { LayoutDashboard, Users, AppWindow, Shield, Activity, Settings, UserCircle, Layers, ShieldCheck, type LucideProps } from 'lucide-react'
import { canSeeNavItem } from '@/lib/consoleRoles'

// The console and account pages, in the sections the sidebar shows them in (components/Sidebar.tsx), and the
// breadcrumb the shell draws from them. Kept apart from the components so tests read it without a browser.

/** `cap` is the console capability of the page (`GET /admin/console-roles`); a console page with none needs Admin. */
export type NavLink = { href: string; label: string; cap?: string }
/** The three tabs of the sidebar's strip: the console, its security and activity pages, and the account pages. */
export type NavTabId = 'console' | 'security' | 'you'
export type NavTab = { id: NavTabId; label: string; icon: React.FC<LucideProps> }
/** `admin` sections are the platform console; only console members see them, each with the pages its role can open.
 * `tab` is the tab of the sidebar whose list holds the section. */
export type NavSection = { label: string; icon: React.FC<LucideProps>; tab: NavTabId; admin?: boolean; items: NavLink[] }

/** The tabs in the order the strip draws them. */
export const navTabs: NavTab[] = [
  { id: 'console', label: 'Console', icon: Layers },
  { id: 'security', label: 'Security', icon: ShieldCheck },
  { id: 'you', label: 'You', icon: UserCircle },
]

export const navSections: NavSection[] = [
  {
    label: 'Overview', icon: LayoutDashboard, tab: 'console', admin: true, items: [
      { href: '/dashboard', label: 'Dashboard', cap: 'stats.read' },
      { href: '/dashboard/analytics', label: 'Analytics', cap: 'analytics.read' },
    ],
  },
  {
    label: 'People', icon: Users, tab: 'console', admin: true, items: [
      { href: '/dashboard/users', label: 'Users', cap: 'users.read' },
      { href: '/dashboard/groups', label: 'Groups' },
      { href: '/dashboard/organizations', label: 'Organizations', cap: 'organizations.list' },
      { href: '/dashboard/directory', label: 'Directory' },
    ],
  },
  {
    label: 'Apps', icon: AppWindow, tab: 'console', admin: true, items: [
      { href: '/dashboard/applications', label: 'Applications', cap: 'clients.read' },
      { href: '/dashboard/roles', label: 'Roles and scopes', cap: 'access_catalog.read' },
      { href: '/dashboard/developer-scopes', label: 'Developer scopes', cap: 'developer_scopes.read' },
      { href: '/dashboard/permissions-sync', label: 'Permissions sync', cap: 'authz.read' },
    ],
  },
  {
    label: 'Security', icon: Shield, tab: 'security', admin: true, items: [
      { href: '/dashboard/security', label: 'Security' },
      { href: '/dashboard/security-events', label: 'Security events', cap: 'security_events.read' },
      { href: '/dashboard/global-sessions', label: 'Global sessions', cap: 'sessions.read' },
      { href: '/dashboard/signing-keys', label: 'Signing keys', cap: 'signing_keys.read' },
      { href: '/dashboard/management-keys', label: 'Management keys', cap: 'management_keys.read' },
      { href: '/dashboard/secrets', label: 'Secrets', cap: 'secrets.read' },
      { href: '/dashboard/impersonation-logs', label: 'Impersonation' },
    ],
  },
  {
    label: 'Activity', icon: Activity, tab: 'security', admin: true, items: [
      { href: '/dashboard/audit', label: 'Audit logs', cap: 'audit.read' },
      { href: '/dashboard/webhooks', label: 'Webhooks', cap: 'webhooks.read' },
      { href: '/dashboard/log-streams', label: 'Log streams' },
    ],
  },
  {
    label: 'Deployment', icon: Settings, tab: 'console', admin: true, items: [
      { href: '/dashboard/branding', label: 'Branding', cap: 'branding.read' },
      { href: '/dashboard/messaging', label: 'Email and SMS', cap: 'messaging.read' },
      { href: '/dashboard/providers', label: 'Providers', cap: 'providers.read' },
      { href: '/dashboard/settings', label: 'Settings', cap: 'settings.read' },
    ],
  },
  {
    label: 'Your account', icon: UserCircle, tab: 'you', items: [
      { href: '/account/profile', label: 'My profile' },
      { href: '/account/security', label: 'Security' },
      { href: '/account/organizations', label: 'Organizations' },
      { href: '/account/sessions', label: 'Sessions' },
      { href: '/account/apps', label: 'Connected apps' },
      { href: '/account/devices', label: 'Trusted devices' },
      { href: '/account/api-keys', label: 'API keys' },
      { href: '/account/credentials', label: 'Sign-in methods' },
      { href: '/account/recovery', label: 'Recovery' },
      { href: '/account/merge', label: 'Merge accounts' },
      { href: '/account/email', label: 'Email' },
      { href: '/account/phone-password', label: 'Set password' },
      { href: '/account/activity', label: 'Activity' },
      { href: '/account/login-history', label: 'Sign-in history' },
      { href: '/account/delete', label: 'Delete account' },
    ],
  },
]

/** The sections this account sees: the account pages for everyone, the console pages its role can open, and a
 * console section only when one of its pages shows. */
export function visibleNavSections(
  all: NavSection[],
  isConsoleMember: boolean,
  role: string | undefined,
  capabilities: Parameters<typeof canSeeNavItem>[2],
): NavSection[] {
  return all.flatMap((section) => {
    if (!section.admin) return [section]
    if (!isConsoleMember) return []
    const items = section.items.filter((item) => canSeeNavItem(role, item.cap, capabilities))
    return items.length ? [{ ...section, items }] : []
  })
}

/** The tabs with a visible section, in strip order. An account that is not a console member has only You. */
export function visibleNavTabs(sections: NavSection[]): NavTab[] {
  return navTabs.filter((tab) => sections.some((s) => s.tab === tab.id))
}

/** The sections of one tab, in list order. */
export function sectionsOfTab(sections: NavSection[], tab: NavTabId): NavSection[] {
  return sections.filter((s) => s.tab === tab)
}

/** The tab whose list holds the page a path belongs to, or `null` for a path in no section. */
export function tabOfPath(sections: NavSection[], pathname: string): NavTabId | null {
  return findNavPage(sections, pathname)?.section.tab ?? null
}

/** The page a path belongs to: its own entry, or the entry it sits under (`/dashboard/users/42` is Users). A
 * prefix counts only at a segment boundary, so `/dashboard/security-events` is not Security. */
export function findNavPage(sections: NavSection[], pathname: string): { section: NavSection; item: NavLink } | null {
  let best: { section: NavSection; item: NavLink } | null = null
  for (const section of sections) {
    for (const item of section.items) {
      const hit = pathname === item.href || (item.href !== '/dashboard' && pathname.startsWith(`${item.href}/`))
      if (hit && (!best || item.href.length > best.item.href.length)) best = { section, item }
    }
  }
  return best
}

export type Crumb = { label: string; href?: string }

/** Where the page sits: its section, then its page. A page under another (a user's detail page) links back to it.
 * A page that is in no section shows the area and its title. */
export function pageTrail(pathname: string, area: string, title: string): Crumb[] {
  const hit = findNavPage(navSections, pathname)
  if (!hit) return [{ label: area }, { label: title }]
  const trail: Crumb[] = hit.section.label === hit.item.label ? [] : [{ label: hit.section.label }]
  if (pathname === hit.item.href || title === hit.item.label) trail.push({ label: hit.item.label })
  else trail.push({ label: hit.item.label, href: hit.item.href }, { label: title })
  return trail
}
