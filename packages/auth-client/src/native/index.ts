export { createNativeAuth, SessionRefreshUnavailableError } from './session';
export type { NativeAuth, NativeAuthOptions, TokenAnswer } from './session';

export { createMemoryTokenStore, createSecureTokenStore, defaultTokenCodec, healthV1Codec, legacySnakeCaseCodec } from './storage';
export type { NativeTokens, SecureStoreLike, SecureTokenStoreOptions, TokenCodec, TokenStore } from './storage';

export { signInStep } from './signin';
export type { MfaContinuation, MfaMethod, PasswordChangeContinuation, SignInOptions, SignInStep } from './signin';

export { PasskeyError, classifyPasskeyFailure, isPasskeyCancellation } from './errors';
export type { PasskeyErrorCode } from './errors';
export { createNativePasskeys } from './passkey';
export type { NativePasskeys, NativePasskeysOptions, PasskeysModule, StepUpMethod } from './passkey';

export { STEP_UP_HEADER, createStepUpProofs, stepUpHeaders, stepUpPurposeOf, withStepUp } from './stepup';
export type { StepUpProof, WithStepUpOptions } from './stepup';

export {
  HostedFlowError,
  bytesToBase64url,
  createHostedFlow,
  createMemoryKeyValue,
  createSecureKeyValue,
  expoCrypto,
  isRedirectTo,
  webCrypto,
} from './hosted';
export type {
  BrowserOutcome,
  CryptoProvider,
  ExpoCryptoLike,
  HostedBegin,
  HostedFlow,
  HostedFlowErrorCode,
  HostedFlowOptions,
  HostedResult,
  KeyValue,
  ReturnTo,
} from './hosted';

// The header and version the core entry sends, for an app that builds its own requests.
export { CLIENT_HEADER, CLIENT_VERSION } from '../version';
