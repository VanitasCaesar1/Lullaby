/**
 * `@treato-private-limited/auth-client/ui`: hooks and unstyled screens for sign-in security. They talk to the app's own
 * BFF routes (see `createSecurityRoutes` in `/web`), so tokens never reach the browser. React is a peer dependency;
 * no styling framework is imposed: pass `className`, `classNames` slots and `labels`.
 */
export { createSecurityApi, DEFAULT_BASE_PATH, SecurityApiError } from './api';
export type { ProofOptions, SecurityApi, SecurityApiOptions } from './api';
export { AuthUiProvider, useAuthUiConfig } from './context';
export type { AuthUiConfig, UiOptions } from './context';
export { useSession } from './useSession';
export type { SessionStatus, UseSession } from './useSession';
export { ALL_SECTIONS, useSecurity } from './useSecurity';
export type { ActivityState, Resource, SecuritySection, StepUpState, UseSecurity, UseSecurityOptions } from './useSecurity';
export { SessionList, deviceLabel } from './SessionList';
export type { SessionListClassNames, SessionListProps } from './SessionList';
export { SecurityCenter } from './SecurityCenter';
export type { SecurityCenterClassNames, SecurityCenterProps } from './SecurityCenter';
export { defaultLabels, resolveLabels } from './labels';
export type { Labels } from './labels';
export type {
  ActivityEvent,
  ActivityPage,
  DeviceSession,
  PasskeySummary,
  SessionInfo,
  SessionUser,
  StepUpOtp,
  StepUpProof,
  StepUpRequest,
  TotpSetup,
  TotpStatus,
} from './types';
