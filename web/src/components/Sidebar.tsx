import { Link, useLocation } from 'react-router'
import {
  LayoutDashboard, Users, Building2, Shield, Key, Settings,
  LogOut, ChevronLeft, ChevronRight, Layers, BookOpen,
  Webhook, UserCircle, Network, Lock, Smartphone, AppWindow,
  Clock, History, KeyRound, Radio, UserCheck, Trash2, Globe, ShieldAlert, Mail,
  ShieldCheck, GitMerge, Plug, Vault, BarChart3, Tag, RefreshCcwDot, UserCog, Send, Palette, SquareTerminal,
  type LucideProps,
} from 'lucide-react'
import { useAuth } from '@/lib/auth'
import { canSeeNavItem } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { cn } from '@/lib/utils'
import { Button } from '@/components/shadcn/button'
import { Logo, LogoMark } from './Logo'

type NavSection = { type: 'section'; label: string; admin?: boolean }
/** `cap` is the console capability of the page (`GET /admin/console-roles`); a console item with none needs Admin. */
type NavLink = { href: string; icon: React.FC<LucideProps>; label: string; admin?: boolean; cap?: string }
type NavItem = NavSection | NavLink

/** `admin` items are the platform console; only console members see them, each the ones its role can open. */
const navItems: NavItem[] = [
  { label: 'Menu', type: 'section', admin: true },
  { href: '/dashboard', icon: LayoutDashboard, label: 'Dashboard', admin: true, cap: 'stats.read' },
  { href: '/dashboard/users', icon: Users, label: 'Users', admin: true, cap: 'users.read' },
  { href: '/dashboard/groups', icon: Layers, label: 'Groups', admin: true },
  { href: '/dashboard/organizations', icon: Building2, label: 'Organizations', admin: true, cap: 'organizations.list' },
  { href: '/dashboard/applications', icon: Key, label: 'Applications', admin: true, cap: 'clients.read' },
  { href: '/dashboard/directory', icon: Network, label: 'Directory', admin: true },
  { href: '/dashboard/analytics', icon: BarChart3, label: 'Analytics', admin: true, cap: 'analytics.read' },
  { label: 'Manage', type: 'section', admin: true },
  { href: '/dashboard/security', icon: Shield, label: 'Security', admin: true },
  { href: '/dashboard/audit', icon: BookOpen, label: 'Audit Logs', admin: true, cap: 'audit.read' },
  { href: '/dashboard/webhooks', icon: Webhook, label: 'Webhooks', admin: true, cap: 'webhooks.read' },
  { href: '/dashboard/providers', icon: Plug, label: 'Providers', admin: true, cap: 'providers.read' },
  { href: '/dashboard/secrets', icon: Vault, label: 'Secrets', admin: true, cap: 'secrets.read' },
  { href: '/dashboard/signing-keys', icon: KeyRound, label: 'Signing keys', admin: true, cap: 'signing_keys.read' },
  { href: '/dashboard/management-keys', icon: SquareTerminal, label: 'Management keys', admin: true, cap: 'management_keys.read' },
  { href: '/dashboard/permissions-sync', icon: RefreshCcwDot, label: 'Permissions sync', admin: true, cap: 'authz.read' },
  { href: '/dashboard/log-streams', icon: Radio, label: 'Log streams', admin: true },
  { href: '/dashboard/messaging', icon: Send, label: 'Email and SMS', admin: true, cap: 'messaging.read' },
  { href: '/dashboard/branding', icon: Palette, label: 'Branding', admin: true, cap: 'branding.read' },
  { href: '/dashboard/roles', icon: UserCog, label: 'Roles and scopes', admin: true, cap: 'access_catalog.read' },
  { href: '/dashboard/developer-scopes', icon: Tag, label: 'Developer scopes', admin: true, cap: 'developer_scopes.read' },
  { href: '/dashboard/settings', icon: Settings, label: 'Settings', admin: true, cap: 'settings.read' },
  { href: '/dashboard/impersonation-logs', icon: UserCheck, label: 'Impersonation', admin: true },
  { href: '/dashboard/global-sessions', icon: Globe, label: 'Global Sessions', admin: true, cap: 'sessions.read' },
  { href: '/dashboard/security-events', icon: ShieldAlert, label: 'Security Events', admin: true, cap: 'security_events.read' },
  { label: 'Account', type: 'section' },
  { href: '/account/profile', icon: UserCircle, label: 'My Profile' },
  { href: '/account/security', icon: Lock, label: 'Security' },
  { href: '/account/organizations', icon: Building2, label: 'Organizations' },
  { href: '/account/sessions', icon: Smartphone, label: 'Sessions' },
  { href: '/account/apps', icon: AppWindow, label: 'Connected Apps' },
  { href: '/account/devices', icon: Shield, label: 'Trusted Devices' },
  { href: '/account/api-keys', icon: KeyRound, label: 'API Keys' },
  { href: '/account/credentials', icon: Key, label: 'Login Methods' },
  { href: '/account/recovery', icon: ShieldCheck, label: 'Recovery' },
  { href: '/account/merge', icon: GitMerge, label: 'Merge Accounts' },
  { href: '/account/email', icon: Mail, label: 'Email' },
  { href: '/account/phone-password', icon: Lock, label: 'Set Password' },
  { href: '/account/activity', icon: Clock, label: 'Activity' },
  { href: '/account/login-history', icon: History, label: 'Login History' },
  { href: '/account/delete', icon: Trash2, label: 'Delete Account' },
]

/** The items this account sees: the account pages for everyone, the console pages its role can open, and a console
 * section heading only above a page that shows. */
export function visibleNavItems(
  all: NavItem[],
  isConsoleMember: boolean,
  role: string | undefined,
  capabilities: Parameters<typeof canSeeNavItem>[2],
): NavItem[] {
  const shown = all.filter((item) => {
    if (!item.admin) return true
    if (!isConsoleMember) return false
    return 'href' in item ? canSeeNavItem(role, item.cap, capabilities) : true
  })
  return shown.filter((item, i) => {
    if (!('type' in item) || !item.admin) return true
    const next = shown[i + 1]
    return !!next && 'href' in next && !!next.admin
  })
}

interface SidebarProps {
  collapsed: boolean
  onToggle: () => void
}

/**
 * The console and account navigation. Flat on the canvas: the current page is a solid blue pill, every other
 * item is a quiet row, and there is no outline in dark. Collapsing it leaves icons only.
 */
export function Sidebar({ collapsed, onToggle }: SidebarProps) {
  const location = useLocation()
  const [{ isConsoleMember, user }, { logout }] = useAuth()
  const capabilities = useConsoleCapabilities(isConsoleMember)
  const items = visibleNavItems(navItems, isConsoleMember, user?.role, capabilities)

  const isActive = (href: string) =>
    location.pathname === href ||
    (href !== '/dashboard' && location.pathname.startsWith(href))

  const renderNavLink = (item: NavLink) => {
    const Icon = item.icon
    const active = isActive(item.href)

    return (
      <Link
        key={item.href}
        to={item.href}
        title={collapsed ? item.label : undefined}
        aria-label={collapsed ? item.label : undefined}
        aria-current={active ? 'page' : undefined}
        className={cn(
          'flex h-10 items-center gap-3 rounded-full px-3 text-[15px] font-medium outline-none transition-colors duration-150',
          'focus-visible:ring-2 focus-visible:ring-[var(--primary-fill)]',
          collapsed && 'justify-center px-0',
          active
            ? 'bg-[var(--primary-fill)] text-primary-foreground'
            : 'text-[var(--soft-ink-2)] hover:bg-[var(--surface-hover)] hover:text-[var(--soft-ink)]',
        )}
      >
        <Icon size={18} className="shrink-0" aria-hidden />
        {!collapsed && <span className="truncate">{item.label}</span>}
      </Link>
    )
  }

  return (
    <aside
      className={cn(
        'flex h-screen shrink-0 flex-col bg-[var(--surface-rail)] transition-[width] duration-200',
        'border-e border-[var(--line-subtle)] dark:border-transparent',
        collapsed ? 'w-[72px]' : 'w-[248px]',
      )}
    >
      <div className={cn('flex h-16 shrink-0 items-center', collapsed ? 'justify-center' : 'px-5')}>
        {collapsed ? <Logo showText={false} /> : <Logo size="sm" />}
      </div>

      <nav aria-label="Main" className="flex-1 space-y-0.5 overflow-y-auto px-3 pb-3">
        {items.map((item) => {
          if ('type' in item) {
            if (collapsed) return null
            return (
              <p key={item.label} className="m-0 px-3 pb-1.5 pt-5 text-[13px] font-medium text-[var(--soft-muted)]">
                {item.label}
              </p>
            )
          }
          return renderNavLink(item)
        })}
      </nav>

      <div className="space-y-1 px-3 pb-3 pt-2">
        <Button
          variant="ghost"
          onClick={() => logout()}
          title={collapsed ? 'Sign out' : undefined}
          aria-label={collapsed ? 'Sign out' : undefined}
          className={cn(
            'w-full justify-start px-3 text-[15px] font-medium text-[var(--soft-ink-2)] hover:bg-[var(--c-error-surface)] hover:text-[var(--c-error)]',
            collapsed && 'justify-center px-0',
          )}
        >
          <LogOut size={18} className="shrink-0" aria-hidden />
          {!collapsed && <span>Sign out</span>}
        </Button>

        <Button
          variant="ghost"
          onClick={onToggle}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className={cn('w-full text-[var(--soft-ink-2)]', collapsed ? 'justify-center' : 'justify-end')}
        >
          {collapsed ? <ChevronRight size={16} aria-hidden /> : <ChevronLeft size={16} aria-hidden />}
        </Button>
      </div>
    </aside>
  )
}
