/**
 * `@treato-private-limited/auth-client/web`: the web adapter. Server-side helpers for the BFF pattern (an httpOnly
 * sealed cookie holds the tokens; they never reach the browser) on Web `Request` and `Response`, so one set serves
 * TanStack Start server routes and Next.js route handlers; plus the browser's passkey wrapper.
 */
export { base64urlToBuffer, base64urlToBytes, bytesToBase64url } from './base64url';
export { createSealer, MIN_SECRET_LENGTH, SealError } from './seal';
export type { Sealer, SealerOptions } from './seal';
export { inProduction, readCookieValues, serializeCookie, withCookies } from './cookies';
export type { CookieOptions } from './cookies';
export { createWebSession } from './session';
export type { IssuedTokens, RefreshOutcome, Resolved, ResolvedOk, WebSession, WebSessionData, WebSessionOptions } from './session';
export { CROSS_ORIGIN_MESSAGE, crossOriginRefusal, guardRefusal, isSameOrigin, publicHost, routedPath, SAFE_METHODS } from './guard';
export type { GuardOptions } from './guard';
export { DEFAULT_LANDING, safeRedirectPath } from './redirect';
export { createOauthBinding } from './oauth-binding';
export type { OauthBinding, OauthBindingOptions } from './oauth-binding';
export { ask, codeOf, decodeClaims, guarded, refusal, refusedWith, retryAfterHeaders, sentence, TOO_MANY, upstreamText } from './answers';
export type { Answer, RefusalOptions, Settled } from './answers';
export { createRouter } from './router';
export type { FrameworkHandler, RouteContext, RouteDef, RouteHandler, Router } from './router';
export { createPasskeyLoginRoutes, createSecurityRoutes, DEFAULT_PASSKEY_PATH, DEFAULT_SECURITY_PATH } from './routes';
export type { PasskeyLoginOptions, PasskeyTokens, SecurityRoutes, SecurityRoutesOptions } from './routes';
export { createPasskeyClient, decodeCreationOptions, decodeRequestOptions, PasskeyError, serializeCredential } from './passkey';
export type { PasskeyClient, PasskeyClientOptions, PasskeyErrorCode } from './passkey';
