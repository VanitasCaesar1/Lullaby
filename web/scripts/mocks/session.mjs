// The harness's fake of the cookie session (`__Host-lullaby_session`). The real cookie is HttpOnly and Secure, which a
// page.route harness on http://127.0.0.1 cannot carry, so each browser context gets one of these instead:
//   - a context starts signed in as a role (the token of fixtures.mjs) or signed out ('');
//   - POST /web/session (the exchange after a sign-in) answers 204 and signs the context in, as the patient unless the
//     access token in the body is the admin's; a body with no refresh token is `401 invalid_session`;
//   - DELETE /web/session signs the context out.
// `tokenOf(headers)` is the identity `answer()` takes as its token: an explicit bearer (the short-lived MFA enrolment
// and consent-lookup calls still send one) wins, else the cookie session.
import { ADMIN_TOKEN, PATIENT_TOKEN } from './fixtures.mjs'

export function createSession(initial = '') {
  let who = initial
  return {
    get signedInAs() { return who },
    tokenOf: (headers) => (headers.authorization ?? '').replace(/^Bearer /, '') || who,
    /** The answer to a /web/session call, or null when the request is something else. */
    handle(method, pathname, body) {
      if (pathname !== '/web/session') return null
      if (method === 'POST') {
        if (!body?.refresh_token) return { status: 401, body: { error: 'invalid_session' } }
        who = body.access_token === ADMIN_TOKEN ? ADMIN_TOKEN : PATIENT_TOKEN
        return { status: 204, body: undefined }
      }
      if (method === 'DELETE') {
        who = ''
        return { status: 204, body: undefined }
      }
      return null
    },
  }
}
