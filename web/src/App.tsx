import React from 'react'
import { BrowserRouter, Routes, Route, useParams, Navigate, useLocation, useNavigate } from 'react-router'
import { ADMIN_MFA_EVENT, SIGN_IN_AGAIN_EVENT, type SignInAgainReason } from '@/lib/api'
import { AuthProvider, useAuth } from '@/lib/auth'
import { Spinner } from '@/components/shadcn/spinner'

// Route code splitting. Only the Universal Login page (the trust surface and the most visited page) and the
// guards ship in the entry chunk. The console, the account pages and the other hosted sign-in pages load on
// demand, each behind a calm Soft UI fallback. `named` adapts a named export for React.lazy.
import { UniversalLogin } from '@/pages/UniversalLogin'
import { SignInFrame } from '@/components/auth/SignInFrame'
import { Skeleton, SoftPage, SoftPageHeader } from '@/components/soft/soft-kit'
import { signInPath } from '@/lib/returnTo'
import { useProductName } from '@/lib/product'
import { usePageTitle } from '@/lib/document-title'
import { tr } from '@/lib/i18n'

function named<T extends Record<string, React.ComponentType<any>>, K extends keyof T>(
  load: () => Promise<T>,
  key: K,
) {
  return React.lazy(() => load().then((m) => ({ default: m[key] })))
}

// The console's sign-in-again prompt (a dialog) loads only when a console route asks for a new sign-in.
const SignInAgainPrompt = named(() => import('@/components/dashboard/SignInAgainPrompt'), 'SignInAgainPrompt')

// The toaster (and sonner with it) loads beside the first page, not in front of it.
const ToastHost = named(() => import('@/components/soft/ToastHost'), 'ToastHost')

// Hosted sign-in pages
const ConsentPage = named(() => import('@/pages/ConsentPage'), 'ConsentPage')
const DevicePage = named(() => import('@/pages/DevicePage'), 'DevicePage')
const PasswordReset = named(() => import('@/pages/auth/PasswordReset'), 'PasswordReset')
const PasswordResetComplete = named(() => import('@/pages/auth/PasswordResetComplete'), 'PasswordResetComplete')
const PhonePasswordReset = named(() => import('@/pages/auth/PhonePasswordReset'), 'PhonePasswordReset')
const RecoverAccount = named(() => import('@/pages/auth/RecoverAccount'), 'RecoverAccount')
const RecoverCancelRoute = named(() => import('@/pages/auth/RecoverCancel'), 'RecoverCancelRoute')
const EmailVerify = named(() => import('@/pages/auth/EmailVerify'), 'EmailVerify')
const MagicLink = named(() => import('@/pages/MagicLink'), 'MagicLink')
const SsoFinish = named(() => import('@/pages/auth/SsoFinish'), 'SsoFinish')
const SsoConfirm = named(() => import('@/pages/auth/SsoConfirm'), 'SsoConfirm')
const AppHandoff = named(() => import('@/pages/AppHandoff'), 'AppHandoff')
const Invite = named(() => import('@/pages/Invite'), 'Invite')
const OrgSetup = named(() => import('@/pages/OrgSetup'), 'OrgSetup')
const SignedOut = named(() => import('@/pages/SignedOut'), 'SignedOut')

// Dashboard pages
const Overview = React.lazy(() => import('@/pages/dashboard/Overview'))
const Users = React.lazy(() => import('@/pages/dashboard/Users'))
const UserDetail = React.lazy(() => import('@/pages/dashboard/UserDetail'))
const Groups = React.lazy(() => import('@/pages/dashboard/Groups'))
const Organizations = React.lazy(() => import('@/pages/dashboard/Organizations'))
const Applications = React.lazy(() => import('@/pages/dashboard/Applications'))
const Directory = React.lazy(() => import('@/pages/dashboard/Directory'))
const Security = React.lazy(() => import('@/pages/dashboard/Security'))
const AuditLogs = React.lazy(() => import('@/pages/dashboard/AuditLogs'))
const Webhooks = React.lazy(() => import('@/pages/dashboard/Webhooks'))
const SettingsPage = React.lazy(() => import('@/pages/dashboard/Settings'))
const Sessions = React.lazy(() => import('@/pages/dashboard/Sessions'))
const ImpersonationLogs = React.lazy(() => import('@/pages/dashboard/ImpersonationLogs'))
const GlobalSessions = React.lazy(() => import('@/pages/dashboard/GlobalSessions'))
const SecurityEvents = React.lazy(() => import('@/pages/dashboard/SecurityEvents'))
const Providers = React.lazy(() => import('@/pages/dashboard/Providers'))
const Secrets = React.lazy(() => import('@/pages/dashboard/Secrets'))
const SigningKeys = React.lazy(() => import('@/pages/dashboard/SigningKeys'))
const ManagementKeys = React.lazy(() => import('@/pages/dashboard/ManagementKeys'))
const PermissionsSync = React.lazy(() => import('@/pages/dashboard/PermissionsSync'))
const LogStreams = React.lazy(() => import('@/pages/dashboard/LogStreams'))
const Messaging = React.lazy(() => import('@/pages/dashboard/Messaging'))
const Branding = React.lazy(() => import('@/pages/dashboard/Branding'))
const DeveloperScopes = React.lazy(() => import('@/pages/dashboard/DeveloperScopes'))
const RolesAndScopes = React.lazy(() => import('@/pages/dashboard/RolesAndScopes'))
const Analytics = React.lazy(() => import('@/pages/dashboard/Analytics'))

// Account pages
const MyProfile = named(() => import('@/pages/account/MyProfile'), 'MyProfile')
const MySecurity = named(() => import('@/pages/account/MySecurity'), 'MySecurity')
const MySessions = named(() => import('@/pages/account/MySessions'), 'MySessions')
const ConnectedApps = named(() => import('@/pages/account/ConnectedApps'), 'ConnectedApps')
const TrustedDevices = named(() => import('@/pages/account/TrustedDevices'), 'TrustedDevices')
const ApiKeys = named(() => import('@/pages/account/ApiKeys'), 'ApiKeys')
const ActivityTimeline = named(() => import('@/pages/account/ActivityTimeline'), 'ActivityTimeline')
const LoginHistory = named(() => import('@/pages/account/LoginHistory'), 'LoginHistory')
const DeleteAccount = named(() => import('@/pages/account/DeleteAccount'), 'DeleteAccount')
const PhonePassword = named(() => import('@/pages/account/PhonePassword'), 'PhonePassword')
const EmailChange = named(() => import('@/pages/account/EmailChange'), 'EmailChange')
const Credentials = named(() => import('@/pages/account/Credentials'), 'Credentials')
const RecoveryContacts = named(() => import('@/pages/account/RecoveryContacts'), 'RecoveryContacts')
const AccountMerge = named(() => import('@/pages/account/AccountMerge'), 'AccountMerge')
const MyOrganizations = named(() => import('@/pages/account/MyOrganizations'), 'MyOrganizations')
const OrganizationSettingsRoute = named(() => import('@/pages/account/OrganizationSettings'), 'OrganizationSettingsRoute')
const EmailChangeConfirm = named(() => import('@/pages/account/EmailChangeConfirm'), 'EmailChangeConfirm')

// Layout: the shells are part of the console and account chunks, not of the entry.
const ConsoleLayout = named(() => import('@/components/shell/AppShell'), 'ConsoleLayout')
const AccountLayout = named(() => import('@/components/shell/AppShell'), 'AccountLayout')

// ── Page titles ─────────────────────────────────────────────────────

const pageTitles: Record<string, string> = {
  '/dashboard': 'Overview',
  '/dashboard/users': 'Users',
  '/dashboard/groups': 'Groups',
  '/dashboard/organizations': 'Organizations',
  '/dashboard/applications': 'Applications',
  '/dashboard/directory': 'Directory',
  '/dashboard/security': 'Security',
  '/dashboard/audit': 'Audit logs',
  '/dashboard/webhooks': 'Webhooks',
  '/dashboard/settings': 'Settings',
  '/dashboard/sessions': 'Sessions',
  '/dashboard/impersonation-logs': 'Impersonation logs',
  '/dashboard/global-sessions': 'Global sessions',
  '/dashboard/security-events': 'Security events',
  '/dashboard/providers': 'Providers',
  '/dashboard/secrets': 'Secrets',
  '/dashboard/signing-keys': 'Signing keys',
  '/dashboard/management-keys': 'Management keys',
  '/dashboard/permissions-sync': 'Permissions sync',
  '/dashboard/log-streams': 'Log streams',
  '/dashboard/messaging': 'Email and SMS',
  '/dashboard/branding': 'Branding',
  '/dashboard/developer-scopes': 'Developer scopes',
  '/dashboard/roles': 'Roles and scopes',
  '/dashboard/analytics': 'Analytics',
  '/account/profile': 'My profile',
  '/account/security': 'Security',
  '/account/sessions': 'Active sessions',
  '/account/apps': 'Connected apps',
  '/account/devices': 'Trusted devices',
  '/account/api-keys': 'API keys',
  '/account/activity': 'Account activity',
  '/account/login-history': 'Sign-in history',
  '/account/delete': 'Delete account',
  '/account/phone-password': 'Set password',
  '/account/email': 'Email address',
  '/account/credentials': 'Sign-in methods',
  '/account/recovery': 'Recovery contacts',
  '/account/merge': 'Merge accounts',
  '/account/organizations': 'Organizations',
}

// ── Guards ──────────────────────────────────────────────────────────

function FullPageSpinner() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-[var(--lx-bg)]">
      <Spinner className="size-8" />
    </div>
  )
}

/** Signed-out visitors go to the phone-capable sign-in page and come back here after it. */
function Guard({ children }: { children: React.ReactNode }) {
  const [state] = useAuth()
  const location = useLocation()

  if (state.loading) return <FullPageSpinner />

  if (!state.authenticated) {
    const back = `${location.pathname}${location.search}${location.hash}`
    return <Navigate to={signInPath(back, state.signedOutReason)} replace />
  }

  return <>{children}</>
}

/** The admin console: signed in and a platform admin. Everyone else goes to their account. */
function AdminGuard({ children }: { children: React.ReactNode }) {
  const [state] = useAuth()
  const navigate = useNavigate()
  // An administrator needs a second factor: the server says so on any admin call, and the console sends them to set one
  // up (the account pages stay open to them; see site/content/docs/operations/admin-console.mdx).
  React.useEffect(() => {
    const go = () => navigate('/account/security?mfa=required', { replace: true })
    window.addEventListener(ADMIN_MFA_EVENT, go)
    return () => window.removeEventListener(ADMIN_MFA_EVENT, go)
  }, [navigate])
  // A console route refused this session but a new sign-in fixes it (the second factor was not used at sign-in, or the
  // session is not the hosted sign-in's): ask to sign in again instead of leaving the page on a dead error.
  const [signInAgain, setSignInAgain] = React.useState<SignInAgainReason | null>(null)
  React.useEffect(() => {
    const ask = (e: Event) => setSignInAgain((cur) => cur ?? ((e as CustomEvent<SignInAgainReason>).detail || 'second_factor'))
    window.addEventListener(SIGN_IN_AGAIN_EVENT, ask)
    return () => window.removeEventListener(SIGN_IN_AGAIN_EVENT, ask)
  }, [])
  if (state.loading) return <FullPageSpinner />
  if (state.authenticated && !state.isConsoleMember) return <Navigate to="/account/profile" replace />
  return (
    <Guard>
      {children}
      {signInAgain && (
        <React.Suspense fallback={null}>
          <SignInAgainPrompt reason={signInAgain} />
        </React.Suspense>
      )}
    </Guard>
  )
}

/** `/`: console members (any console role) open the console, everyone else their account. */
function RoleHome() {
  const [state] = useAuth()
  if (state.loading) return <FullPageSpinner />
  if (!state.authenticated) return <Navigate to={signInPath()} replace />
  return <Navigate to={state.isConsoleMember ? '/dashboard' : '/account/profile'} replace />
}

/**
 * `/login` was a second, email-only sign-in page that lacked the captcha, the second-factor
 * enrollment and the SSO redirect. It is the same page as `/universal-login` now; the query
 * (return_to, reason, OAuth parameters) travels with it.
 */
function LoginRedirect() {
  const { search, hash } = useLocation()
  return <Navigate to={`/universal-login${search}${hash}`} replace />
}

// ── Loading fallbacks ───────────────────────────────────────────────
// Calm, no motion beyond the skeleton's own pulse, and the same boxes as what replaces them: a sign-in card, the
// shell, or the page title and a few rows.

/** Hosted sign-in pages: the same frame and card, a heading bar, two fields and the primary. */
function SignInFallback() {
  return (
    <SignInFrame>
      <div role="status" aria-label={tr('common.loading', "Loading")} className="flex flex-col gap-4">
        <Skeleton className="mx-auto h-7 w-2/3 rounded-xl" />
        <Skeleton className="h-12 rounded-2xl" />
        <Skeleton className="h-12 rounded-2xl" />
        <Skeleton className="h-11 rounded-full" />
      </div>
    </SignInFrame>
  )
}

/** The page inside a loaded shell: its title (from the route table) and a few rows, claimed like a real page. */
function PageFallback({ title }: { title: string }) {
  return (
    <SoftPage>
      <SoftPageHeader title={title} />
      <div role="status" aria-label="Loading" /* design-allow: copy (the console and account pages stay English) */ className="flex flex-col gap-3">
        {Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-14 rounded-2xl" />)}
      </div>
    </SoftPage>
  )
}

/** The shell while its chunk loads: the sidebar's width, the inset page, its bar's height and the page column. */
function ShellFallback({ title, width }: { title: string; width: 'console' | 'account' }) {
  return (
    <div className="flex h-svh overflow-hidden bg-sidebar">
      <div className="hidden w-(--sidebar-width) shrink-0 p-2 lg:block">
        <Skeleton className="h-full rounded-5" />
      </div>
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden bg-background md:m-2 md:rounded-5 md:shadow-raised lg:ml-0">
        <div className="h-14 shrink-0" />
        <div className={width === 'console' ? 'mx-auto w-full max-w-[1200px]' : 'mx-auto w-full max-w-[880px]'}>
          <PageFallback title={title} />
        </div>
      </div>
    </div>
  )
}

// ── Route wrappers ──────────────────────────────────────────────────

/** An admin console page. The shell and the page each load on demand; once the shell is in, only the page waits. */
function D({ path, children }: { path: string; children: React.ReactNode }) {
  const title = pageTitles[path] ?? 'Console'
  usePageTitle(title, useProductName())
  return (
    <AdminGuard>
      <React.Suspense fallback={<ShellFallback title={title} width="console" />}>
        <ConsoleLayout title={title}>
          <React.Suspense fallback={<PageFallback title={title} />}>{children}</React.Suspense>
        </ConsoleLayout>
      </React.Suspense>
    </AdminGuard>
  )
}

/** An account page (any signed-in user). */
function A({ path, children }: { path: string; children: React.ReactNode }) {
  const title = pageTitles[path] ?? 'Account'
  usePageTitle(title, useProductName())
  return (
    <Guard>
      <React.Suspense fallback={<ShellFallback title={title} width="account" />}>
        <AccountLayout title={title}>
          <React.Suspense fallback={<PageFallback title={title} />}>{children}</React.Suspense>
        </AccountLayout>
      </React.Suspense>
    </Guard>
  )
}

function ResetComplete() {
  const { token } = useParams()
  return <PasswordResetComplete token={token || ''} />
}

function VerifyEmail() {
  const { token } = useParams()
  return <EmailVerify token={token || ''} />
}

/** `/verify-email?token=`: the link the verification email carries (crates/auth/src/email.rs). */
function VerifyEmailQuery() {
  const token = new URLSearchParams(useLocation().search).get('token') || ''
  return <EmailVerify token={token} />
}

/** `/email-change?token=`: the link the email-change message carries (email_change.rs). */
function EmailChangeRoute() {
  const token = new URLSearchParams(useLocation().search).get('token') || ''
  return <Guard><EmailChangeConfirm token={token} /></Guard>
}

function MagicLinkRoute() {
  const { token } = useParams()
  return <MagicLink token={token || ''} />
}

function UserDetailRoute() {
  const { id } = useParams()
  return <D path="/dashboard/users"><UserDetail userId={id || ''} /></D>
}

// ── App ─────────────────────────────────────────────────────────────


export default function App() {
  // The tab title is written by the server for the first page (`<page> · <brand>`) and kept by each page after it:
  // the sign-in frame, and the console and account wrappers below (`lib/document-title.ts`).
  return (
    <AuthProvider>
      <React.Suspense fallback={null}><ToastHost /></React.Suspense>
      <BrowserRouter>
        {/* Hosted sign-in pages load on demand behind the sign-in frame; the console and account wrappers
            (D, A) carry their own boundaries. */}
        <React.Suspense fallback={<SignInFallback />}>
        <Routes>
            {/* Public auth pages */}
            <Route path="/login" element={<LoginRedirect />} />
            {/* Sign-up is code first on the sign-in page (POST /register is closed, security audit 30 Oct 2026). */}
            <Route path="/register" element={<Navigate to="/universal-login" replace />} />
            <Route path="/universal-login" element={<UniversalLogin />} />
            <Route path="/signed-in" element={<AppHandoff />} />
            {/* Where GET /oauth/end-session ends when the app asked for no registered address to return to. */}
            <Route path="/signed-out" element={<SignedOut />} />
            <Route path="/device" element={<DevicePage />} />
            <Route path="/authorize/consent" element={<ConsentPage />} />
            <Route path="/password/reset" element={<PasswordReset />} />
            <Route path="/password/reset/:token" element={<ResetComplete />} />
            <Route path="/reset-password" element={<PhonePasswordReset />} />
            <Route path="/recover" element={<RecoverAccount />} />
            <Route path="/recover/cancel" element={<RecoverCancelRoute />} />
            <Route path="/email/verify/:token" element={<VerifyEmail />} />
            <Route path="/magic/:token?" element={<MagicLinkRoute />} />
            <Route path="/verify-email" element={<VerifyEmailQuery />} />
            <Route path="/email-change" element={<EmailChangeRoute />} />
            {/* Where an organization sign-in comes back to (design §A.18): the finished sign-in, and the first-link proof. */}
            <Route path="/sign-in/sso" element={<SsoFinish />} />
            <Route path="/sign-in/sso-confirm" element={<SsoConfirm />} />
            <Route path="/account" element={<Navigate to="/account/profile" replace />} />
            <Route path="/" element={<RoleHome />} />

            {/* Dashboard */}
            <Route path="/dashboard" element={<D path="/dashboard"><Overview /></D>} />
            <Route path="/dashboard/users" element={<D path="/dashboard/users"><Users /></D>} />
            <Route path="/dashboard/users/:id" element={<UserDetailRoute />} />
            <Route path="/dashboard/groups" element={<D path="/dashboard/groups"><Groups /></D>} />
            <Route path="/dashboard/organizations" element={<D path="/dashboard/organizations"><Organizations /></D>} />
            <Route path="/dashboard/applications" element={<D path="/dashboard/applications"><Applications /></D>} />
            <Route path="/dashboard/directory" element={<D path="/dashboard/directory"><Directory /></D>} />
            <Route path="/dashboard/security" element={<D path="/dashboard/security"><Security /></D>} />
            <Route path="/dashboard/audit" element={<D path="/dashboard/audit"><AuditLogs /></D>} />
            <Route path="/dashboard/webhooks" element={<D path="/dashboard/webhooks"><Webhooks /></D>} />
            <Route path="/dashboard/settings" element={<D path="/dashboard/settings"><SettingsPage /></D>} />
            {/* The old console profile duplicated /account/security (and its QR code and passkey steps were broken). */}
            <Route path="/dashboard/profile" element={<Navigate to="/account/security" replace />} />
            <Route path="/dashboard/sessions" element={<D path="/dashboard/sessions"><Sessions /></D>} />
            <Route path="/dashboard/impersonation-logs" element={<D path="/dashboard/impersonation-logs"><ImpersonationLogs /></D>} />
            <Route path="/dashboard/global-sessions" element={<D path="/dashboard/global-sessions"><GlobalSessions /></D>} />
            <Route path="/dashboard/security-events" element={<D path="/dashboard/security-events"><SecurityEvents /></D>} />
            <Route path="/dashboard/providers" element={<D path="/dashboard/providers"><Providers /></D>} />
            <Route path="/dashboard/secrets" element={<D path="/dashboard/secrets"><Secrets /></D>} />
            <Route path="/dashboard/signing-keys" element={<D path="/dashboard/signing-keys"><SigningKeys /></D>} />
            <Route path="/dashboard/management-keys" element={<D path="/dashboard/management-keys"><ManagementKeys /></D>} />
            <Route path="/dashboard/permissions-sync" element={<D path="/dashboard/permissions-sync"><PermissionsSync /></D>} />
            <Route path="/dashboard/log-streams" element={<D path="/dashboard/log-streams"><LogStreams /></D>} />
            <Route path="/dashboard/messaging" element={<D path="/dashboard/messaging"><Messaging /></D>} />
            <Route path="/dashboard/branding" element={<D path="/dashboard/branding"><Branding /></D>} />
            <Route path="/dashboard/developer-scopes" element={<D path="/dashboard/developer-scopes"><DeveloperScopes /></D>} />
            <Route path="/dashboard/roles" element={<D path="/dashboard/roles"><RolesAndScopes /></D>} />
            <Route path="/dashboard/analytics" element={<D path="/dashboard/analytics"><Analytics /></D>} />

            {/* Account */}
            <Route path="/account/profile" element={<A path="/account/profile"><MyProfile /></A>} />
            <Route path="/account/security" element={<A path="/account/security"><MySecurity /></A>} />
            <Route path="/account/sessions" element={<A path="/account/sessions"><MySessions /></A>} />
            <Route path="/account/apps" element={<A path="/account/apps"><ConnectedApps /></A>} />
            <Route path="/account/devices" element={<A path="/account/devices"><TrustedDevices /></A>} />
            <Route path="/account/api-keys" element={<A path="/account/api-keys"><ApiKeys /></A>} />
            <Route path="/account/activity" element={<A path="/account/activity"><ActivityTimeline /></A>} />
            <Route path="/account/login-history" element={<A path="/account/login-history"><LoginHistory /></A>} />
            <Route path="/account/delete" element={<A path="/account/delete"><DeleteAccount /></A>} />
            <Route path="/account/phone-password" element={<A path="/account/phone-password"><PhonePassword /></A>} />
            <Route path="/account/email" element={<A path="/account/email"><EmailChange /></A>} />
            <Route path="/account/credentials" element={<A path="/account/credentials"><Credentials /></A>} />
            <Route path="/account/recovery" element={<A path="/account/recovery"><RecoveryContacts /></A>} />
            <Route path="/account/merge" element={<A path="/account/merge"><AccountMerge /></A>} />
            <Route path="/account/organizations" element={<A path="/account/organizations"><MyOrganizations /></A>} />
            <Route path="/account/organizations/:id" element={<A path="/account/organizations"><OrganizationSettingsRoute /></A>} />
            <Route path="/invite/:token" element={<Invite />} />
            {/* The IT contact's setup portal: no account, no Guard. /org-setup/test is where a test sign-in returns. */}
            <Route path="/org-setup" element={<OrgSetup />} />
            <Route path="/org-setup/test" element={<OrgSetup />} />

            {/* Catch-all */}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </React.Suspense>
        </BrowserRouter>
      </AuthProvider>
  )
}
