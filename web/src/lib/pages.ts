/**
 * The ids of `data-lx-page`: which hosted page is shown. They are the `page:` lines of `contracts/css.txt`, written from
 * `PAGES` in `crates/common/src/branding/css.rs`; `pages.test.ts` fails when this list and that file differ.
 *
 * The page map, which hosted page carries which id (mirrors the comment beside `PAGES`):
 *
 * - `UniversalLogin`, `SsoFinish`, `SsoConfirm`, `AppHandoff`: `sign-in`;
 * - `EmailVerify`: `sign-up`;
 * - `PasswordReset`, `PhonePasswordReset`, `PasswordResetComplete`, `RecoverAccount`, `RecoverCancel`: `recovery`;
 * - `DevicePage`: `device`;
 * - `ConsentPage`: `consent`;
 * - `OrgSetup`: `org-setup`;
 * - `Invite`: `invitation`;
 * - `MagicLink`: `magic-link`;
 * - `mfa` is set while the `mfa` flow runs, on whichever page hosts it (Phase 3); until then the MFA steps carry their
 *   page's id;
 * - `signed-out` is reserved for design-system Phase 4.
 */
export const PAGE_IDS = [
  'sign-in',
  'sign-up',
  'recovery',
  'mfa',
  'device',
  'consent',
  'org-setup',
  'invitation',
  'magic-link',
  'signed-out',
] as const

export type PageId = (typeof PAGE_IDS)[number]

/**
 * Which page component carries which id: the same map as the list above, as data. `pages.test.ts` reads each component's
 * source and checks that it passes its id to `SignInFrame` (or `StatusCard`, which passes it on).
 */
export const PAGE_OF = {
  UniversalLogin: 'sign-in',
  SsoFinish: 'sign-in',
  SsoConfirm: 'sign-in',
  AppHandoff: 'sign-in',
  EmailVerify: 'sign-up',
  PasswordReset: 'recovery',
  PhonePasswordReset: 'recovery',
  PasswordResetComplete: 'recovery',
  RecoverAccount: 'recovery',
  RecoverCancel: 'recovery',
  DevicePage: 'device',
  ConsentPage: 'consent',
  OrgSetup: 'org-setup',
  Invite: 'invitation',
  MagicLink: 'magic-link',
} as const satisfies Record<string, PageId>
