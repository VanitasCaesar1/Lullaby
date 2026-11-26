import { useCallback, useEffect, useRef, useState } from 'react';

import { SecurityApiError } from './api';
import { useAuthUiConfig } from './context';
import type { UiOptions } from './context';
import type { SessionUser } from './types';

export type SessionStatus = 'loading' | 'authenticated' | 'anonymous' | 'error';

export interface UseSession {
  status: SessionStatus;
  user: SessionUser | null;
  /** Set when `status` is `error` (the server could not be reached: do not treat that as signed out). */
  error: SecurityApiError | null;
  /** Ask the server again. */
  refresh: () => Promise<void>;
  /** End the session: the server revokes it and clears the cookie. */
  signOut: () => Promise<void>;
}

/** Who is signed in, from the app's BFF (`GET <base>/session`). The page never holds a token. */
export function useSession(options: UiOptions = {}): UseSession {
  const { api } = useAuthUiConfig(options);
  const [state, setState] = useState<{ status: SessionStatus; user: SessionUser | null; error: SecurityApiError | null }>({
    status: 'loading',
    user: null,
    error: null,
  });
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Each ask, and each sign-out, takes a number; only the newest may write. A `session()` that was in flight when the
  // person signed out must not make them authenticated again when it lands.
  const latest = useRef(0);

  const refresh = useCallback(async () => {
    const mine = ++latest.current;
    const current = (): boolean => mounted.current && latest.current === mine;
    try {
      const info = await api.session();
      if (!current()) return;
      setState(info.authenticated ? { status: 'authenticated', user: info.user ?? null, error: null } : { status: 'anonymous', user: null, error: null });
    } catch (error) {
      if (!current()) return;
      if (error instanceof SecurityApiError && error.status === 401) setState({ status: 'anonymous', user: null, error: null });
      else setState({ status: 'error', user: null, error: error instanceof SecurityApiError ? error : new SecurityApiError({ status: 0, message: 'Something went wrong. Please try again.' }) });
    }
  }, [api]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const signOut = useCallback(async () => {
    latest.current++;
    try {
      await api.signOut();
    } finally {
      if (mounted.current) setState({ status: 'anonymous', user: null, error: null });
    }
  }, [api]);

  return { ...state, refresh, signOut };
}
