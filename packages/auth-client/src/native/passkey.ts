import {
  completeStepUp,
  loginMfaPasskeyFinish,
  loginMfaPasskeyStart,
  passkeyLoginFinish,
  passkeyLoginStart,
  passkeyRegisterFinish,
  passkeyRegisterStart,
  sendStepUpCode,
  startStepUpPasskey,
} from '../generated/sdk.gen';
import type { PasskeyInfo } from '../generated/types.gen';
import { PasskeyError, classifyPasskeyFailure } from './errors';
import type { NativeAuth } from './session';
import { signInStep } from './signin';
import type { MfaContinuation, SignInStep } from './signin';
import { STEP_UP_HEADER, withStepUp } from './stepup';
import type { StepUpProof } from './stepup';

/** The part of `react-native-passkeys` this uses: pass `import * as Passkeys from 'react-native-passkeys'`. */
export interface PasskeysModule {
  isSupported(): boolean | Promise<boolean>;
  get(options: never): Promise<unknown>;
  create(options: never): Promise<unknown>;
}

export interface NativePasskeysOptions {
  auth: NativeAuth;
  passkeys: PasskeysModule;
  /** Sent on the sign-in finish calls (`example-mobile`, `example-health`). */
  clientId?: string;
  /** Sent as `app_source` on the sign-in finish calls. */
  appSource?: string;
}

export type StepUpMethod =
  | { method: 'passkey' }
  | { method: 'totp'; code?: string }
  /** The code sent to the phone or email on the account (`sendStepUpCode` first); `requestId` is what that answered. */
  | { method: 'otp'; code?: string; requestId?: string };

export interface NativePasskeys {
  /** Whether this phone can do passkeys. Never throws. */
  isSupported(): Promise<boolean>;
  /**
   * Passkey sign-in. With an `identifier` the challenge is narrowed to that account; without one it is discoverable and
   * the system sheet lets the person choose. Resolves with the next step (see `SignInStep`).
   */
  signIn(options?: { identifier?: string }): Promise<SignInStep>;
  /** Answers an `mfa_required` step with a passkey. A cancel rejects with `PasskeyError('cancelled')` and leaves the step open. */
  verifyMfa(mfa: MfaContinuation): Promise<SignInStep>;
  /**
   * Adds a passkey to the signed-in account. When Lullaby answers `403 step_up_required` (an account with a factor
   * needs a `factor_enrol` proof), `stepUp` is asked for the proof and the start is retried once with it.
   */
  register(options: { name: string; stepUp?: (purpose: string) => Promise<string | StepUpProof> }): Promise<PasskeyInfo>;
  /** Sends a step-up code to the phone or email on the account; pass `requestId` and the code to `mintStepUpProof` with `method: 'otp'`. */
  sendStepUpCode(): Promise<{ requestId: string; channel: string; destinationHint: string }>;
  /** Proves it is the person, for one purpose. The proof goes in `X-Lullaby-Step-Up` on the call that asked for it. */
  mintStepUpProof(purpose: string, how: StepUpMethod): Promise<StepUpProof>;
}

/** webauthn-rs's `{ publicKey: {...} }` wrapper is not what the OS module takes; the bare options are. */
function publicKeyOptions(challenge: unknown): never {
  const wrapped = challenge as { publicKey?: unknown } | null;
  return (wrapped && typeof wrapped === 'object' && wrapped.publicKey ? wrapped.publicKey : challenge) as never;
}

export function createNativePasskeys(config: NativePasskeysOptions): NativePasskeys {
  const { auth, passkeys } = config;
  const client = auth.client;
  const finishFields = {
    ...(config.clientId ? { client_id: config.clientId } : {}),
    ...(config.appSource ? { app_source: config.appSource } : {}),
  };

  const isSupported = async (): Promise<boolean> => {
    try {
      return Boolean(await passkeys.isSupported());
    } catch {
      return false;
    }
  };
  const requireSupport = async (): Promise<void> => {
    if (!(await isSupported())) throw new PasskeyError('unsupported', 'Passkeys are not available on this phone.');
  };

  /** Runs a native ceremony; whatever the OS throws is sorted into a `PasskeyError`, and "nothing" is a cancel. */
  async function ceremony(run: () => Promise<unknown>): Promise<unknown> {
    let credential: unknown;
    try {
      credential = await run();
    } catch (error) {
      throw classifyPasskeyFailure(error);
    }
    if (!credential) throw new PasskeyError('cancelled', 'The passkey prompt was closed.');
    return credential;
  }
  const assert = (challenge: unknown) => ceremony(() => passkeys.get(publicKeyOptions(challenge)));

  async function signIn({ identifier }: { identifier?: string } = {}): Promise<SignInStep> {
    await requireSupport();
    const trimmed = identifier?.trim();
    const { data: start } = await passkeyLoginStart({ client, body: trimmed ? { identifier: trimmed } : {}, throwOnError: true });
    const credential = await assert(start.challenge);
    const { data } = await passkeyLoginFinish({
      client,
      body: { credential, session_id: start.session_id, ...finishFields },
      throwOnError: true,
    });
    return signInStep(auth, data as never, { clientId: config.clientId, appSource: config.appSource });
  }

  async function verifyMfa(mfa: MfaContinuation): Promise<SignInStep> {
    await requireSupport();
    return mfa.withToken(async (mfaToken) => {
      const { data: start } = await loginMfaPasskeyStart({ client, body: { mfa_token: mfaToken }, throwOnError: true });
      const credential = await assert(start.challenge);
      const { data } = await loginMfaPasskeyFinish({
        client,
        body: { mfa_token: mfaToken, session_id: start.session_id, credential, ...finishFields },
        throwOnError: true,
      });
      return signInStep(auth, data, { clientId: config.clientId, appSource: config.appSource });
    });
  }

  async function register({ name, stepUp }: { name: string; stepUp?: (purpose: string) => Promise<string | StepUpProof> }): Promise<PasskeyInfo> {
    await requireSupport();
    const label = name.trim() || 'This device';
    const begin = (proof?: string) =>
      passkeyRegisterStart({ client, headers: proof ? { [STEP_UP_HEADER]: proof } : {}, throwOnError: true });
    const { data: start } = stepUp ? await withStepUp(begin, { getProof: stepUp }) : await begin();
    const credential = await ceremony(() => passkeys.create(publicKeyOptions(start.challenge)));
    const { data } = await passkeyRegisterFinish({
      client,
      body: { session_id: start.session_id, name: label, credential },
      throwOnError: true,
    });
    return data;
  }

  async function mintStepUpProof(purpose: string, how: StepUpMethod): Promise<StepUpProof> {
    let body;
    if (how.method === 'passkey') {
      await requireSupport();
      const { data: start } = await startStepUpPasskey({ client, throwOnError: true });
      const credential = await assert(start.challenge);
      body = { purpose, method: 'passkey' as const, challenge_id: start.challenge_id, credential };
    } else if (how.method === 'totp') {
      if (!how.code) throw new Error('An authenticator code is needed to confirm this.');
      body = { purpose, method: 'totp' as const, code: how.code };
    } else {
      if (!how.code) throw new Error('The code that was sent is needed to confirm this.');
      body = { purpose, method: 'otp' as const, otp: how.code, ...(how.requestId ? { request_id: how.requestId } : {}) };
    }
    const { data } = await completeStepUp({ client, body, throwOnError: true });
    return { token: data.proof_token, purpose: data.purpose, expiresAt: (auth.options.now?.() ?? Date.now()) + data.expires_in * 1000 };
  }

  async function sendCode() {
    const { data } = await sendStepUpCode({ client, throwOnError: true });
    return { requestId: data.request_id, channel: data.channel, destinationHint: data.destination_hint };
  }

  return { isSupported, signIn, verifyMfa, register, mintStepUpProof, sendStepUpCode: sendCode };
}
