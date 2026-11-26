/** Sent as `X-Lullaby-Client`. `test/version.test.ts` keeps it equal to package.json. */
export const CLIENT_VERSION = '0.3.0';

/** The header that tells the server this client retries a `401 token_stale` once. */
export const CLIENT_HEADER = 'X-Lullaby-Client';
