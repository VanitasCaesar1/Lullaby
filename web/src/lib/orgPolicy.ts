/**
 * How members of an organization sign in: the settings only an owner (or a platform admin) changes, and the words for
 * what the server refuses (`PUT /organizations/:id/policy`, enterprise SSO phase B, B5a).
 */
import { ApiError } from '@/lib/api'
import type { OrgPolicyChange, OrgPolicyDryRun } from '@/lib/api/orgs'

/** `organizations.settings` as `GET /organizations/:id` sends it. */
export interface OrgSettings {
  enforce_sso: boolean
  allow_password_login: boolean
  auto_provision_users: boolean
  default_role: 'owner' | 'admin' | 'member'
}

export type PolicyField = 'enforce_sso' | 'allow_password_login' | 'auto_provision_users'

/** The policy change for one field. The server keeps every field the change leaves out. */
export function policyChange(field: PolicyField, value: boolean): OrgPolicyChange {
  return { [field]: value }
}

/** What the dialog says about a dry run: the accounts it governs and who would be left without a way in. */
export function dryRunText(dry: OrgPolicyDryRun): string[] {
  const lines: string[] = []
  if (dry.governed_accounts > 0) {
    lines.push(`${dry.governed_accounts} ${dry.governed_accounts === 1 ? 'account signs' : 'accounts sign'} in on the enforced domains.`)
  }
  if (dry.stranded_staff > 0) {
    lines.push(`${dry.stranded_staff} ${dry.stranded_staff === 1 ? 'admin has' : 'admins have'} no link to your identity provider and no passkey or authenticator app to fall back on.`)
  }
  for (const code of dry.blockers) lines.push(policyCodeText(code, dry.stranded_owners))
  return lines
}

/** What the confirmation dialog says for turning `field` to `value`. */
export function policyChangeText(field: PolicyField, value: boolean): { title: string; body: string; confirm: string } {
  switch (field) {
    case 'enforce_sso':
      return value
        ? {
            title: 'Require single sign-on?',
            body: 'Members on the organization\'s verified domains can no longer sign in with a code, a link or a social account, and a passkey or password works only if you keep the password fallback on. Every owner needs a passkey, or a password with an authenticator app, as a way back in if the identity provider is down.',
            confirm: 'Require SSO',
          }
        : {
            title: 'Stop requiring single sign-on?',
            body: 'Members can sign in with their usual methods again.',
            confirm: 'Stop requiring',
          }
    case 'allow_password_login':
      return value
        ? {
            title: 'Allow passwords and passkeys?',
            body: 'While single sign-on is required, members can still sign in with a password or a passkey. Use it as the fallback for an identity provider outage.',
            confirm: 'Allow',
          }
        : {
            title: 'Turn the password fallback off?',
            body: 'Members cannot sign in with a password. With single sign-on required, only the identity provider works (owners keep their emergency sign-in).',
            confirm: 'Turn off',
          }
    case 'auto_provision_users':
      return value
        ? {
            title: 'Create accounts on first sign-in?',
            body: 'A person the identity provider signs in who has no seat gets one as a member.',
            confirm: 'Turn on',
          }
        : {
            title: 'Stop creating accounts on first sign-in?',
            body: 'Only people who already have a seat can sign in through single sign-on.',
            confirm: 'Turn off',
          }
  }
}

/** The words for one refusal code of a policy change. */
export function policyCodeText(code: string, strandedOwners = 0): string {
  switch (code) {
    case 'owner_required':
      return 'Only an owner of the organization can change how members sign in.'
    case 'owner_stranded': {
      const who = strandedOwners === 1 ? '1 owner has' : strandedOwners > 1 ? `${strandedOwners} owners have` : 'An owner has'
      return `${who} no passkey, and no password with an authenticator app, to sign in with if single sign-on is down. Ask them to add one, then try again.`
    }
    case 'invalid_default_role':
      return 'New members can only get the member role.'
    case 'sso_not_live':
      return 'Set up and approve a single sign-on connection first.'
    case 'sso_not_tested':
      return 'Run a test sign-in of the live connection first. One in the last 30 days counts.'
    case 'no_live_link':
      return 'Sign in once through your identity provider before requiring it.'
    case 'platform_staff_on_domain':
      return "A platform administrator's account has an address on an enforced domain and would have to sign in through your identity provider."
    case 'idp_mfa_unproven':
      return 'Nothing shows your identity provider asks for a second factor. Run a test sign-in that uses one first.'
    case 'domain_not_approved':
      return 'Only an approved domain can be enforced.'
    case 'policy_changed':
      return 'Someone else changed the policy. Close this and try again.'
    default:
      return 'This change is not allowed right now.'
  }
}

/** The words for a refused settings change; anything else is shown as the server sent it. */
export function policyErrorText(err: unknown): string {
  if (err instanceof ApiError) {
    const body = (err.body && typeof err.body === 'object' ? err.body : {}) as Record<string, unknown>
    if (typeof body.error === 'string' && body.error !== 'step_up_required') {
      const n = typeof body.stranded_owners === 'number' ? body.stranded_owners : 0
      const text = policyCodeText(body.error, n)
      if (text !== 'This change is not allowed right now.') return text
    }
  }
  return err instanceof Error ? err.message : 'Something went wrong. Try again.'
}
