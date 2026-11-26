/**
 * Which step-up purposes a code sent to the phone or inbox can never mint. The server refuses `method: "otp"` for
 * every purpose in `ANCHORED_STEP_UP_PURPOSES` (`crates/common/src/mobile_auth.rs`) and for `factor_enrol`, `mfa_change` and `passkey_change` (`FACTOR_ONLY_STEP_UP_PURPOSES`), so the
 * dialog offers only the authenticator app and passkeys for them. Kept here, apart from the dialog, so a test can read
 * it and a new anchored purpose cannot be forgotten in the UI.
 */
import type { StepUpPurpose } from '@/lib/api/console'

export const FACTOR_ONLY: ReadonlySet<StepUpPurpose> = new Set<StepUpPurpose>([
  'factor_enrol',
  // Changing a factor ("sudo mode"): regenerating backup codes or turning the app off, removing a passkey. The server
  // refuses a code for them (`FACTOR_ONLY_STEP_UP_PURPOSES`). `password_change` is not here: a first password on an
  // account that has only a phone or inbox has nothing else to confirm with.
  'mfa_change',
  'passkey_change',
  'sso_link_remove',
  'sso_policy_change',
  // Issuing or revoking an organization's IT setup link: spent on the change's own transaction, anchored per
  // organization, never by an emailed code.
  'setup_link_manage',
  // Rotating, promoting, cancelling or revoking a SAML connection's SP key: anchored per organization too.
  'sso_sp_key_change',
  // Directory sync (SCIM): creating the directory or a token, switching it, mapping groups to roles. Anchored per
  // organization, spent on the change's own transaction, never by an emailed code.
  'scim_manage',
  'scim_authority',
  'scim_group_map',
  // Creating, changing, deleting, rotating, testing or replaying an organization's own webhook: anchored per organization,
  // never by an emailed code.
  'org_webhook_change',
])
