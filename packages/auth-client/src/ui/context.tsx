import { createContext, createElement, useContext, useMemo } from 'react';
import type { ReactNode } from 'react';

import { createPasskeyClient } from '../web/passkey';
import type { PasskeyClient } from '../web/passkey';
import { createSecurityApi } from './api';
import type { SecurityApi, SecurityApiOptions } from './api';

export interface AuthUiConfig extends SecurityApiOptions {
  /** The passkey client the screens use (default: one that follows `basePath`). */
  passkey?: PasskeyClient;
}

const AuthUiContext = createContext<AuthUiConfig>({});

/** Sets the base path, fetch and passkey client once for every hook and screen below it. */
export function AuthUiProvider(props: AuthUiConfig & { children?: ReactNode }): ReactNode {
  const { children, ...config } = props;
  const { basePath, fetch, passkey } = config;
  const value = useMemo(() => ({ basePath, fetch, passkey }), [basePath, fetch, passkey]);
  return createElement(AuthUiContext.Provider, { value }, children);
}

export interface UiOptions extends AuthUiConfig {
  /** A ready-made client (tests, or an app that shares one). */
  api?: SecurityApi;
}

/** Options given to a hook win over the provider's. */
export function useAuthUiConfig(options: UiOptions = {}): { api: SecurityApi; passkey: PasskeyClient } {
  const context = useContext(AuthUiContext);
  const basePath = options.basePath ?? context.basePath;
  const fetchFn = options.fetch ?? context.fetch;
  const api = useMemo(() => options.api ?? createSecurityApi({ basePath, fetch: fetchFn }), [options.api, basePath, fetchFn]);
  const given = options.passkey ?? context.passkey;
  const passkey = useMemo(() => given ?? createPasskeyClient({ securityPath: api.basePath, fetch: fetchFn }), [given, api.basePath, fetchFn]);
  return { api, passkey };
}
