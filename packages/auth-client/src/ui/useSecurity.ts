import { useCallback, useEffect, useRef, useState } from 'react';

import { needsStepUp, stepUpPurpose } from './errors';
import { SecurityApiError } from './api';
import { useAuthUiConfig } from './context';
import type { UiOptions } from './context';
import type { ActivityEvent, DeviceSession, PasskeySummary, StepUpProof, TotpSetup, TotpStatus } from './types';

export type SecuritySection = 'sessions' | 'password' | 'totp' | 'passkeys' | 'activity';
export const ALL_SECTIONS: readonly SecuritySection[] = ['sessions', 'password', 'totp', 'passkeys', 'activity'];

export interface Resource<T> {
  /** `idle` until the section is wanted. */
  status: 'idle' | 'loading' | 'ready' | 'error';
  data: T | undefined;
  error: SecurityApiError | undefined;
  reload: () => Promise<void>;
}

export interface ActivityState {
  status: Resource<unknown>['status'];
  events: ActivityEvent[];
  total: number;
  hasMore: boolean;
  error: SecurityApiError | undefined;
  loadMore: () => Promise<void>;
  reload: () => Promise<void>;
}

export interface StepUpState {
  /** The purpose a check is needed for (an action was refused with `step_up_required`), else null. */
  needed: string | null;
  /** Whether a proof is held and still good. */
  hasProof: boolean;
  /** Confirm it is you. Resolves when the proof is kept; rejects with the server's sentence when it is wrong. */
  confirm: (input: { purpose?: string; method: 'totp'; code: string } | { purpose?: string; method: 'passkey' }) => Promise<void>;
  /** Close the check without confirming. */
  cancel: () => void;
}

export interface UseSecurityOptions extends UiOptions {
  /** Which sections to load (default all). */
  sections?: readonly SecuritySection[];
  /** Called when any call finds the session over, so the app can send the person to sign-in. */
  onSignedOut?: () => void;
}

export interface UseSecurity {
  sessions: Resource<DeviceSession[]>;
  totp: Resource<TotpStatus>;
  passkeys: Resource<PasskeySummary[]>;
  activity: ActivityState;
  revokeSession: (id: string) => Promise<void>;
  /** Signs out every other device; resolves with how many. */
  revokeOthers: () => Promise<number>;
  changePassword: (current: string, next: string) => Promise<{ warnings: string[] }>;
  /** Starts setting up the authenticator app. May reject with `step_up_required` (see `stepUp`). */
  totpSetup: (code?: string) => Promise<TotpSetup>;
  /** Confirms with a code from the app; resolves with the backup codes, shown once. */
  totpEnable: (code: string) => Promise<string[]>;
  totpDisable: (code: string) => Promise<void>;
  regenerateBackupCodes: () => Promise<string[]>;
  removePasskey: (id: string) => Promise<void>;
  /** Adds a passkey to this account. May reject with `step_up_required` (see `stepUp`) or a `PasskeyError`. */
  addPasskey: (name: string) => Promise<void>;
  stepUp: StepUpState;
  /** True where the browser can make passkeys (known after the first render). */
  passkeySupported: boolean;
  reloadAll: () => Promise<void>;
}

const FACTOR_ENROL = 'factor_enrol';
/** A proof is treated as spent this long before the server's clock says so. */
const PROOF_MARGIN_MS = 5_000;
const ACTIVITY_PAGE = 20;

function asApiError(error: unknown): SecurityApiError {
  if (error instanceof SecurityApiError) return error;
  return new SecurityApiError({ status: 0, message: 'Something went wrong. Please try again.' });
}

function useResource<T>(load: () => Promise<T>, enabled: boolean, guard: <R>(run: () => Promise<R>) => Promise<R>) {
  const [state, setState] = useState<{ status: Resource<T>['status']; data: T | undefined; error: SecurityApiError | undefined }>({
    status: enabled ? 'loading' : 'idle',
    data: undefined,
    error: undefined,
  });
  const mounted = useRef(true);
  const loadRef = useRef(load);
  loadRef.current = load;
  const guardRef = useRef(guard);
  guardRef.current = guard;
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const reload = useCallback(async () => {
    setState((s) => ({ ...s, status: s.data === undefined ? 'loading' : s.status, error: undefined }));
    try {
      const data = await guardRef.current(() => loadRef.current());
      if (mounted.current) setState({ status: 'ready', data, error: undefined });
    } catch (error) {
      // A session that ended leaves nothing of the person's on screen; any other failure keeps what was loaded.
      if (mounted.current) setState((s) => ({ status: 'error', data: error instanceof SecurityApiError && error.sessionEnded ? undefined : s.data, error: asApiError(error) }));
    }
  }, []);

  useEffect(() => {
    if (enabled) void reload();
  }, [enabled, reload]);

  const mutate = useCallback((update: (current: T | undefined) => T | undefined) => {
    setState((s) => ({ ...s, data: update(s.data) }));
  }, []);

  const resource: Resource<T> = { status: state.status, data: state.data, error: state.error, reload };
  return { resource, mutate };
}

/** Everything a security centre shows and does, over the app's BFF routes. The page never holds a token. */
export function useSecurity(options: UseSecurityOptions = {}): UseSecurity {
  const { api, passkey } = useAuthUiConfig(options);
  const sections = options.sections ?? ALL_SECTIONS;
  const wants = (section: SecuritySection): boolean => sections.includes(section);

  const onSignedOut = useRef(options.onSignedOut);
  onSignedOut.current = options.onSignedOut;
  const guard = useCallback(async <R,>(run: () => Promise<R>): Promise<R> => {
    try {
      return await run();
    } catch (error) {
      if (error instanceof SecurityApiError && error.sessionEnded) onSignedOut.current?.();
      throw error;
    }
  }, []);

  const [passkeySupported, setPasskeySupported] = useState(false);
  useEffect(() => {
    setPasskeySupported(passkey.isSupported());
  }, [passkey]);

  const sessions = useResource(() => api.sessions(), wants('sessions'), guard);
  const totp = useResource(() => api.totp(), wants('totp') || wants('passkeys'), guard);
  const passkeys = useResource(() => api.passkeys(), wants('passkeys') || wants('totp'), guard);

  // activity
  const [activity, setActivity] = useState<{ status: Resource<unknown>['status']; events: ActivityEvent[]; total: number; cursor: string | null; error: SecurityApiError | undefined }>({
    status: wants('activity') ? 'loading' : 'idle',
    events: [],
    total: 0,
    cursor: null,
    error: undefined,
  });
  const cursorRef = useRef<string | null>(null);
  cursorRef.current = activity.cursor;
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const loadActivity = useCallback(
    async (more: boolean) => {
      setActivity((s) => ({ ...s, status: s.events.length === 0 || !more ? 'loading' : s.status, error: undefined }));
      try {
        const page = await guard(() => api.activity({ limit: ACTIVITY_PAGE, before: more ? (cursorRef.current ?? undefined) : undefined }));
        if (!mounted.current) return;
        setActivity((s) => ({ status: 'ready', events: more ? [...s.events, ...page.events] : page.events, total: page.total, cursor: page.next_cursor, error: undefined }));
      } catch (error) {
        if (mounted.current) setActivity((s) => ({ ...s, status: 'error', error: asApiError(error) }));
      }
    },
    [api, guard],
  );
  const activityWanted = wants('activity');
  useEffect(() => {
    if (activityWanted) void loadActivity(false);
  }, [activityWanted, loadActivity]);

  // step-up
  const [needed, setNeeded] = useState<string | null>(null);
  const proof = useRef<{ value: string; purpose: string; expiresAt: number } | null>(null);
  /** The purpose each action last asked for (read from its `step_up_required`), so a held proof is only sent where it fits. */
  const askedFor = useRef<Record<string, string>>({});
  const [hasProof, setHasProof] = useState(false);
  const currentProof = (purpose: string | undefined): string | undefined => {
    const held = proof.current;
    if (!purpose || !held || held.purpose !== purpose || Date.now() >= held.expiresAt - PROOF_MARGIN_MS) return undefined;
    return held.value;
  };
  const dropProof = (): void => {
    proof.current = null;
    setHasProof(false);
  };
  const keepProof = (out: StepUpProof): void => {
    proof.current = { value: out.proof, purpose: out.purpose, expiresAt: Date.now() + out.expires_in * 1000 };
    setHasProof(out.expires_in * 1000 > PROOF_MARGIN_MS);
    setNeeded(null);
  };
  /**
   * Runs an action that Treato ID may gate behind a proof. `run` gets the held proof when one was minted for what this
   * action last asked for (`initial` before it has asked). A `step_up_required` refusal opens the check for the purpose
   * the server named (`factor_enrol` when it named none) and forgets the proof this call sent (a proof held for another
   * action is kept); a success spends the proof it sent.
   */
  const withProof = async <R,>(key: string, run: (stepUpProof?: string) => Promise<R>, initial?: string): Promise<R> => {
    const sent = currentProof(askedFor.current[key] ?? initial);
    try {
      const out = await guard(() => run(sent));
      if (sent) dropProof();
      return out;
    } catch (error) {
      if (needsStepUp(error)) {
        const purpose = stepUpPurpose(error) ?? FACTOR_ENROL;
        askedFor.current[key] = purpose;
        // Only a proof this call sent and Treato ID refused is spent; a proof held for another action stays.
        if (sent) dropProof();
        setNeeded(purpose);
      }
      throw error;
    }
  };

  const stepUp: StepUpState = {
    needed,
    hasProof,
    async confirm(input) {
      const purpose = input.purpose ?? needed ?? FACTOR_ENROL;
      if (input.method === 'passkey') {
        keepProof(await guard(() => passkey.stepUp({ purpose })));
      } else {
        keepProof(await guard(() => api.stepUp({ purpose, method: 'totp', code: input.code })));
      }
    },
    cancel: () => setNeeded(null),
  };

  const reloadAll = async (): Promise<void> => {
    await Promise.all([sessions.resource.reload(), totp.resource.reload(), passkeys.resource.reload(), loadActivity(false)]);
  };

  return {
    sessions: sessions.resource,
    totp: totp.resource,
    passkeys: passkeys.resource,
    activity: {
      status: activity.status,
      events: activity.events,
      total: activity.total,
      hasMore: activity.cursor !== null,
      error: activity.error,
      loadMore: () => loadActivity(true),
      reload: () => loadActivity(false),
    },
    async revokeSession(id) {
      await guard(() => api.revokeSession(id));
      sessions.mutate((list) => list?.filter((s) => s.id !== id));
    },
    async revokeOthers() {
      const count = await withProof('revokeOthers', (stepUpProof) => api.revokeOthers({ stepUpProof }));
      sessions.mutate((list) => list?.filter((s) => s.is_current));
      return count;
    },
    changePassword: (current, next) =>
      withProof('changePassword', (stepUpProof) => api.changePassword({ current_password: current, new_password: next, stepUpProof })),
    totpSetup: (code) => withProof('totpSetup', (stepUpProof) => api.totpSetup({ code, stepUpProof }), FACTOR_ENROL),
    async totpEnable(code) {
      const codes = await guard(() => api.totpEnable(code));
      await totp.resource.reload();
      return codes;
    },
    async totpDisable(code) {
      await withProof('totpDisable', (stepUpProof) => api.totpDisable(code, { stepUpProof }));
      await totp.resource.reload();
    },
    async regenerateBackupCodes() {
      const codes = await withProof('regenerateBackupCodes', (stepUpProof) => api.regenerateBackupCodes({ stepUpProof }));
      await totp.resource.reload();
      return codes;
    },
    async removePasskey(id) {
      await withProof('removePasskey', (stepUpProof) => api.removePasskey(id, { stepUpProof }));
      passkeys.mutate((list) => list?.filter((p) => p.id !== id));
    },
    async addPasskey(name) {
      await withProof('addPasskey', (stepUpProof) => passkey.register({ name, stepUpProof }), FACTOR_ENROL);
      await passkeys.resource.reload();
    },
    stepUp,
    passkeySupported,
    reloadAll,
  };
}
