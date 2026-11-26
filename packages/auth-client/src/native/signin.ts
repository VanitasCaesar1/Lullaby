import { completePasswordChange, loginMfa } from '../generated/sdk.gen';
import type { LoginResponse } from '../generated/types.gen';
import type { NativeAuth } from './session';
import type { NativeTokens } from './storage';

export type MfaMethod = 'totp' | 'backup' | 'passkey' | (string & {});

/**
 * The second step of a sign-in, as the app sees it. Treato ID's `mfa_token` lives in a closure: it is not a property,
 * not in `JSON.stringify`, not in `String()` and never written to storage. It dies with the step (`discard`, a finished
 * sign-in, or the app's process).
 */
export interface MfaContinuation {
  /** What the account can answer with, in the order Treato ID listed them. */
  readonly methods: MfaMethod[];
  /** Finishes with an authenticator or backup code. A wrong code rejects with `AuthApiError` and leaves the step open. */
  verify(input: { method: 'totp' | 'backup'; code: string; trustDevice?: boolean; deviceFingerprint?: string }): Promise<SignInStep>;
  /** For the passkey adapter: runs `use` with the token without handing it to the caller. Ends the step when `use` resolves. */
  withToken<T>(use: (mfaToken: string) => Promise<T>): Promise<T>;
  /** Ends the step and forgets the token. */
  discard(): void;
  toJSON(): { methods: MfaMethod[] };
}

export interface PasswordChangeContinuation {
  /** Sets the new password. The person then signs in again with it; nothing is stored. */
  complete(newPassword: string): Promise<void>;
  discard(): void;
  toJSON(): Record<string, never>;
}

export type SignInStep =
  | { status: 'signed_in'; tokens: NativeTokens }
  | { status: 'mfa_required'; mfa: MfaContinuation }
  /** The account must use a second factor and has none yet: send the person to set one up. */
  | { status: 'mfa_enrollment_required' }
  | { status: 'password_change_required'; passwordChange: PasswordChangeContinuation };

const ENDED = 'This sign-in step has ended. Start the sign-in again.';

/** A token that can be used, then is gone. Not a property of anything it is handed to. */
function secret(value: string) {
  let held: string | undefined = value;
  return {
    async use<T>(fn: (token: string) => Promise<T>): Promise<T> {
      if (held === undefined) throw new Error(ENDED);
      return fn(held);
    },
    end(): void {
      held = undefined;
    },
  };
}

export interface SignInOptions {
  clientId?: string;
  appSource?: string;
}

/**
 * Turns a sign-in answer (`POST /login`, a passkey finish, `/login/mfa`…) into the next step: tokens stored, or the
 * second factor or password change still owed.
 */
export async function signInStep(auth: NativeAuth, answer: LoginResponse, options: SignInOptions = {}): Promise<SignInStep> {
  if (answer.requires_mfa) {
    const methods = (answer.mfa_methods ?? []) as MfaMethod[];
    if (answer.enrollment_required || methods.length === 0) return { status: 'mfa_enrollment_required' };
    if (!answer.mfa_token) throw new Error('Multi-factor sign-in could not be started: no challenge came back.');
    const token = secret(answer.mfa_token);
    const mfa: MfaContinuation = {
      methods,
      verify: (input) =>
        token.use(async (mfaToken) => {
          const { data } = await loginMfa({
            client: auth.client,
            body: {
              mfa_token: mfaToken,
              code: input.code,
              method: input.method,
              trust_device: input.trustDevice ?? false,
              ...(input.deviceFingerprint ? { device_fingerprint: input.deviceFingerprint } : {}),
              ...(options.clientId ? { client_id: options.clientId } : {}),
              ...(options.appSource ? { app_source: options.appSource } : {}),
            },
            throwOnError: true,
          });
          const next = await signInStep(auth, data, options);
          if (next.status === 'signed_in') token.end();
          return next;
        }),
      withToken: (use) =>
        token.use(async (mfaToken) => {
          const result = await use(mfaToken);
          token.end();
          return result;
        }),
      discard: () => token.end(),
      toJSON: () => ({ methods }),
    };
    return { status: 'mfa_required', mfa };
  }
  if (answer.password_change_required) {
    if (!answer.password_change_token) throw new Error('A password change is owed but no token came back.');
    const token = secret(answer.password_change_token);
    return {
      status: 'password_change_required',
      passwordChange: {
        complete: (newPassword) =>
          token.use(async (passwordChangeToken) => {
            await completePasswordChange({
              client: auth.client,
              body: { password_change_token: passwordChangeToken, new_password: newPassword },
              throwOnError: true,
            });
            token.end();
          }),
        discard: () => token.end(),
        toJSON: () => ({}),
      },
    };
  }
  const tokens = await auth.acceptTokens(answer);
  return { status: 'signed_in', tokens };
}
