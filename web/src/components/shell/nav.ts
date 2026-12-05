import { LayoutDashboard, Users, AppWindow, Shield, Activity, Settings, UserCircle, type LucideProps } from 'lucide-react'
import { canSeeNavItem } from '@/lib/consoleRoles'

// The console and account pages, in the sections the sidebar shows them in (components/Sidebar.tsx), and the
// breadcrumb the shell draws from them. Kept apart from the components so tests read it without a browser.

/** `cap` is the console capability of the page (`GET /admin/console-roles`); a console page with none needs Admin. */
export type NavLink = { href: string; label: string; cap?: string }
/** `admin` sections are the platform console; only console members see them, each with the pages its role can open. */
export type NavSection = { label: string; icon: React.FC<LucideProps>; admin?: boolean; items: NavLink[] }

export const navSections: NavSection[] = [
  {
    label: 'Overview', icon: LayoutDashboard, admin: true, items: [
      { href: '/dashboard', label: 'Dashboard', cap: 'stats.read' },
      { href: '/dashboard/analytics', label: 'Analytics', cap: 'analytics.read' },
    ],
  },
  {
    label: 'People', icon: Users, admin: true, items: [
      { href: '/dashboard/users', label: 'Users', cap: 'users.read' },
      { href: '/dashboard/groups', label: 'Groups' },
      { href: '/dashboard/organizations', label: 'Organizations', cap: 'organizations.list' },
      { href: '/dashboard/directory', label: 'Directory' },
    ],
  },
  {
    label: 'Apps', icon: AppWindow, admin: true, items: [
      { href: '/dashboard/applications', label: 'Applications', cap: 'clients.read' },
      { href: '/dashboard/roles', label: 'Roles and scopes', cap: 'access_catalog.read' },
      { href: '/dashboard/developer-scopes', label: 'Developer scopes', cap: 'developer_scopes.read' },
      { href: '/dashboard/permissions-sync', label: 'Permissions sync', cap: 'authz.read' },
    ],
  },
  {
    label: 'Security', icon: Shield, admin: true, items: [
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
    label: 'Activity', icon: Activity, admin: true, items: [
      { href: '/dashboard/audit', label: 'Audit logs', cap: 'audit.read' },
      { href: '/dashboard/webhooks', label: 'Webhooks', cap: 'webhooks.read' },
      { href: '/dashboard/log-streams', label: 'Log streams' },
    ],
  },
  {
    label: 'Deployment', icon: Settings, admin: true, items: [
      { href: '/dashboard/branding', label: 'Branding', cap: 'branding.read' },
      { href: '/dashboard/messaging', label: 'Email and SMS', cap: 'messaging.read' },
      { href: '/dashboard/providers', label: 'Providers', cap: 'providers.read' },
      { href: '/dashboard/settings', label: 'Settings', cap: 'settings.read' },
    ],
  },
  {
    label: 'Your account', icon: UserCircle, items: [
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
