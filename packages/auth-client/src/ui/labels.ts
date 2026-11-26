/** Every word the screens say. Pass `labels` to translate or reword any of them. */
export interface Labels {
  tryAgain: string;
  loading: string;
  // devices
  sessionsTitle: string;
  thisDevice: string;
  signOutDevice: string;
  signOutOthers: string;
  noOtherDevices: string;
  unknownDevice: string;
  lastUsed: string;
  // password
  passwordTitle: string;
  currentPassword: string;
  newPassword: string;
  changePassword: string;
  passwordChanged: string;
  passwordFieldsMissing: string;
  // authenticator app
  totpTitle: string;
  totpOff: string;
  totpOn: string;
  totpSetup: string;
  totpScan: string;
  totpQrAlt: string;
  totpOrType: string;
  totpCode: string;
  totpConfirm: string;
  totpCancel: string;
  totpDisable: string;
  totpDisableCode: string;
  totpDisableConfirm: string;
  backupCodesTitle: string;
  backupCodesLeft: (count: number) => string;
  backupCodesNote: string;
  backupCodesReplaced: string;
  backupCodesRegenerate: string;
  backupCodesSaved: string;
  // passkeys
  passkeysTitle: string;
  passkeysNone: string;
  passkeyName: string;
  passkeyDefaultName: string;
  addPasskey: string;
  removePasskey: string;
  passkeyUnsupported: string;
  addedOn: string;
  // activity
  activityTitle: string;
  activityNone: string;
  showMore: string;
  // step-up
  stepUpTitle: string;
  stepUpText: string;
  stepUpWithPasskey: string;
  stepUpCode: string;
  stepUpConfirm: string;
  stepUpCancel: string;
}

export const defaultLabels: Labels = {
  tryAgain: 'Try again',
  loading: 'Loading…',
  sessionsTitle: 'Where you are signed in',
  thisDevice: 'This device',
  signOutDevice: 'Sign out',
  signOutOthers: 'Sign out all other devices',
  noOtherDevices: 'You are not signed in anywhere else.',
  unknownDevice: 'Unknown device',
  lastUsed: 'Last used',
  passwordTitle: 'Password',
  currentPassword: 'Current password',
  newPassword: 'New password',
  changePassword: 'Change password',
  passwordChanged: 'Your password was changed.',
  passwordFieldsMissing: 'Enter your current password and a new one.',
  totpTitle: 'Authenticator app',
  totpOff: 'Not turned on.',
  totpOn: 'Turned on.',
  totpSetup: 'Set up authenticator app',
  totpScan: 'Scan this with your authenticator app, then type the 6-digit code it shows.',
  totpQrAlt: 'QR code to scan with your authenticator app',
  totpOrType: 'Cannot scan? Type this key into your app:',
  totpCode: 'Code from your app',
  totpConfirm: 'Turn on',
  totpCancel: 'Cancel',
  totpDisable: 'Turn off',
  totpDisableCode: 'Code from your app or a backup code',
  totpDisableConfirm: 'Turn off authenticator app',
  backupCodesTitle: 'Backup codes',
  backupCodesLeft: (count) => `${count} backup ${count === 1 ? 'code' : 'codes'} left`,
  backupCodesNote: 'Save these now. Each works once and we will not show them again.',
  backupCodesReplaced: 'Your old codes no longer work.',
  backupCodesRegenerate: 'Make new backup codes',
  backupCodesSaved: 'I have saved them',
  passkeysTitle: 'Passkeys',
  passkeysNone: 'You have no passkeys yet.',
  passkeyName: 'Name for this passkey',
  passkeyDefaultName: 'My passkey',
  addPasskey: 'Add a passkey',
  removePasskey: 'Remove',
  passkeyUnsupported: 'This browser does not support passkeys.',
  addedOn: 'Added',
  activityTitle: 'Recent activity',
  activityNone: 'Nothing to show yet.',
  showMore: 'Show more',
  stepUpTitle: 'Confirm it is you',
  stepUpText: 'This change needs a second check.',
  stepUpWithPasskey: 'Use a passkey',
  stepUpCode: 'Code from your authenticator app',
  stepUpConfirm: 'Confirm',
  stepUpCancel: 'Cancel',
};

export function resolveLabels(overrides?: Partial<Labels>): Labels {
  return overrides ? { ...defaultLabels, ...overrides } : defaultLabels;
}

/** Joins class names; undefined when there are none, so no empty `class` attribute is written. */
export function cx(...names: Array<string | false | null | undefined>): string | undefined {
  const joined = names.filter(Boolean).join(' ');
  return joined === '' ? undefined : joined;
}
