export type PasskeyErrorCode =
  /** This device (or the native module) has no passkeys. */
  | 'unsupported'
  /** The person backed out of the system sheet, or it gave nothing back. Stay on the screen; say nothing. */
  | 'cancelled'
  /** The phone has no passkey for this account or site. Offer another way to sign in. */
  | 'no_credentials'
  /** This phone already holds a passkey for the account. */
  | 'already_registered'
  /** Anything else the OS refused with; `cause` is the native error. */
  | 'failed';

/**
 * A passkey ceremony that did not finish on the phone. A refusal by Treato ID is not one of these: it stays an
 * `AuthApiError`. `cancelled` and `no_credentials` are kept apart on purpose: the first is the person's choice and gets
 * no message, the second is a state of the phone and gets an alternative.
 */
export class PasskeyError extends Error {
  readonly code: PasskeyErrorCode;

  constructor(code: PasskeyErrorCode, message: string, options: { cause?: unknown } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'PasskeyError';
    this.code = code;
  }
}

const NO_CREDENTIALS = /NoCredential|no (matching )?(passkeys?|credentials?) (are |is )?(available|found|saved)|no credentials available/i;
const CANCELLED = /cancel|NotAllowed|AbortError|dismiss/i;
const ALREADY = /InvalidState|already (registered|exists)|excludeCredentials/i;

function fingerprint(error: unknown): string {
  if (typeof error !== 'object' || error === null) return String(error);
  const { name, code, message } = error as { name?: unknown; code?: unknown; message?: unknown };
  return [name, code, message].filter((part): part is string => typeof part === 'string').join(' ');
}

/**
 * Sorts what `react-native-passkeys` (or the OS under it) throws. "No credentials" is tested first because Android's
 * `NoCredentialException` can arrive with a message that also says "cancel". `NotAllowed` is WebAuthn's own name for
 * "the person declined or the sheet timed out"; a native error that names neither a missing credential nor a cancel
 * is `failed`.
 */
export function classifyPasskeyFailure(error: unknown): PasskeyError {
  if (error instanceof PasskeyError) return error;
  const text = fingerprint(error);
  if (NO_CREDENTIALS.test(text)) return new PasskeyError('no_credentials', 'No passkey for this account on this phone.', { cause: error });
  if (ALREADY.test(text)) return new PasskeyError('already_registered', 'This phone already has a passkey for the account.', { cause: error });
  if (CANCELLED.test(text)) return new PasskeyError('cancelled', 'The passkey prompt was closed.', { cause: error });
  return new PasskeyError('failed', 'The passkey could not be used on this phone.', { cause: error });
}

/** Whether an error is the person backing out of the passkey sheet. */
export const isPasskeyCancellation = (error: unknown): boolean => error instanceof PasskeyError && error.code === 'cancelled';
