   (function() {
  'use strict';

  // ==================== Content Sections ====================
  const sections = {

    // ==================== OVERVIEW ====================
    overview: `
      <h1>Treato ID</h1>
      <p class="subtitle">A self-hosted OAuth 2.0 and OpenID Connect identity provider. Like Google Accounts, but yours.</p>

      <h2>What is Treato ID?</h2>
      <p>Treato ID is a complete identity platform that handles authentication, authorization, and user management for your applications. It implements industry-standard protocols so any OAuth 2.0 or OIDC-compatible library works out of the box.</p>

      <h3>Core Features</h3>
      <ul>
        <li>OAuth 2.0 Authorization Code flow with PKCE</li>
        <li>OpenID Connect 1.0 (ID tokens, discovery, JWKS)</li>
        <li>Device Authorization Grant (RFC 8628) for TVs, CLIs</li>
        <li>Token Introspection (RFC 7662) and Revocation (RFC 7009)</li>
        <li>Pushed Authorization Requests (RFC 9126)</li>
        <li>Dynamic Client Registration (RFC 7591)</li>
        <li>Token Exchange (RFC 8693)</li>
        <li>Multi-factor authentication (TOTP, passkeys, backup codes)</li>
        <li>Phone-based OTP login</li>
        <li>Enterprise SSO (SAML 2.0, OIDC federation)</li>
        <li>Organization and member management</li>
        <li>Webhooks for event notifications</li>
        <li>Admin dashboard and audit logging</li>
      </ul>

      <h2>OIDC Auto-Discovery</h2>
      <p>Any OIDC-compatible library can auto-configure itself from the discovery endpoint:</p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">URL</span></div>
        <pre>https://id.treato.com/.well-known/openid-configuration</pre>
      </div>
      <p>This works with NextAuth.js, Passport.js, <code>golang.org/x/oauth2</code>, and any library that supports OIDC discovery.</p>

      <h2>Client Types</h2>
      <table class="docs-table">
        <thead><tr><th>Type</th><th>Use Case</th><th>Secret?</th><th>PKCE?</th></tr></thead>
        <tbody>
          <tr><td><code>public</code></td><td>SPAs, mobile apps, CLIs</td><td>No</td><td>Required (S256)</td></tr>
          <tr><td><code>confidential</code></td><td>Server-side apps</td><td>Yes</td><td>Recommended</td></tr>
        </tbody>
      </table>

      <h2>Token Lifetimes</h2>
      <table class="docs-table">
        <thead><tr><th>Token</th><th>Default TTL</th><th>Config Key</th></tr></thead>
        <tbody>
          <tr><td>Access token</td><td>15 minutes</td><td><code>jwt.access_token_ttl_secs</code></td></tr>
          <tr><td>Refresh token</td><td>30 days</td><td><code>jwt.refresh_token_ttl_secs</code></td></tr>
          <tr><td>Authorization code</td><td>10 minutes</td><td>Hardcoded</td></tr>
          <tr><td>ID token</td><td>Same as access token</td><td>Follows access token TTL</td></tr>
        </tbody>
      </table>
    `,

    // ==================== QUICK START ====================
    quickstart: `
      <h1>Quick Start</h1>
      <p class="subtitle">Get "Sign in with Treato ID" working in under 5 minutes.</p>

      <h2>1. Register Your App</h2>
      <p>Create an OAuth client for your application:</p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy" data-copy="register-client">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/clients \\
  -H "Content-Type: application/json" \\
  -d '{
    "client_id": "my-app",
    "name": "My Application",
    "redirect_uris": ["https://myapp.com/callback"],
    "scopes": ["openid", "profile", "email"],
    "client_type": "public"
  }'</pre>
      </div>
      <div class="callout callout-tip"><span class="callout-icon">💡</span><div>For server-side apps, use <code>"client_type": "confidential"</code> to get a client secret.</div></div>

      <h2>2. Redirect User to Treato ID</h2>
      <p>Build the authorization URL and redirect the user:</p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">URL</span></div>
        <pre>https://id.treato.com/authorize?
  response_type=code&amp;
  client_id=my-app&amp;
  redirect_uri=https://myapp.com/callback&amp;
  scope=openid profile email&amp;
  state=random-csrf-token&amp;
  code_challenge=BASE64URL(SHA256(verifier))&amp;
  code_challenge_method=S256</pre>
      </div>
      <p>Treato ID shows a login form. After authentication (including MFA if enabled), Treato ID redirects back with an authorization code.</p>

      <h2>3. Exchange Code for Tokens</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/token \\
  -d "grant_type=authorization_code" \\
  -d "code=AUTHORIZATION_CODE" \\
  -d "redirect_uri=https://myapp.com/callback" \\
  -d "client_id=my-app" \\
  -d "code_verifier=ORIGINAL_VERIFIER"</pre>
      </div>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900,
  "id_token": "eyJ...",
  "refresh_token": "abc...",
  "scope": "openid profile email"
}</pre>
      </div>

      <h2>4. Get User Info</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl https://id.treato.com/userinfo \\
  -H "Authorization: Bearer ACCESS_TOKEN"</pre>
      </div>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "name": "Jane Doe",
  "email": "jane@example.com",
  "email_verified": true
}</pre>
      </div>
    `,

    // ==================== CONCEPTS ====================
    concepts: `
      <h1>Concepts</h1>
      <p class="subtitle">Key concepts to understand before integrating with Treato ID.</p>

      <h2>OAuth 2.0 Roles</h2>
      <table class="docs-table">
        <thead><tr><th>Role</th><th>Description</th><th>In Treato ID</th></tr></thead>
        <tbody>
          <tr><td>Resource Owner</td><td>The user who owns the data</td><td>The person signing in</td></tr>
          <tr><td>Client</td><td>The application requesting access</td><td>Your registered app</td></tr>
          <tr><td>Authorization Server</td><td>Issues tokens after authentication</td><td>Treato ID itself</td></tr>
          <tr><td>Resource Server</td><td>Hosts protected resources</td><td>Your API backend</td></tr>
        </tbody>
      </table>

      <h2>Tokens</h2>
      <h3>Access Token</h3>
      <p>A short-lived JWT used to access protected resources. Include it in the <code>Authorization: Bearer</code> header. Default lifetime: 15 minutes.</p>

      <h3>Refresh Token</h3>
      <p>A long-lived opaque token used to get new access tokens without re-authentication. Requires the <code>offline_access</code> scope. Refresh tokens are rotated on each use — the old token is invalidated and a new one is issued.</p>
      <div class="callout callout-info"><span class="callout-icon">ℹ️</span><div>Treato ID implements a 30-second grace period for refresh token rotation. If the old token is used within 30 seconds of rotation, it still works. This prevents race conditions in concurrent requests.</div></div>

      <h3>ID Token</h3>
      <p>An OIDC-specific JWT containing user identity claims (<code>sub</code>, <code>name</code>, <code>email</code>). Only issued when the <code>openid</code> scope is requested.</p>

      <h2>PKCE (Proof Key for Code Exchange)</h2>
      <p>PKCE prevents authorization code interception attacks. It's required for public clients and recommended for all clients.</p>
      <ol>
        <li>Generate a random <code>code_verifier</code> (43-128 characters)</li>
        <li>Compute <code>code_challenge = BASE64URL(SHA256(code_verifier))</code></li>
        <li>Send <code>code_challenge</code> in the authorization request</li>
        <li>Send <code>code_verifier</code> in the token exchange</li>
      </ol>

      <h2>Scopes</h2>
      <table class="docs-table">
        <thead><tr><th>Scope</th><th>What It Grants</th></tr></thead>
        <tbody>
          <tr><td><code>openid</code></td><td>ID token with <code>sub</code> claim</td></tr>
          <tr><td><code>profile</code></td><td><code>name</code>, <code>picture</code> in ID token and userinfo</td></tr>
          <tr><td><code>email</code></td><td><code>email</code>, <code>email_verified</code> in ID token and userinfo</td></tr>
          <tr><td><code>offline_access</code></td><td>Refresh token for long-lived sessions</td></tr>
        </tbody>
      </table>

      <h2>First-Party vs Third-Party Apps</h2>
      <p>First-party apps (your own apps) skip the consent screen — users go straight through after login. Third-party apps show a consent screen listing requested permissions.</p>
      <p>Treato ID supports incremental consent: if a third-party app requests additional scopes later, only the new scopes are shown for approval.</p>
    `,

    // ==================== AUTHORIZATION CODE ====================
    'authorization-code': `
      <h1>Authorization Code Flow</h1>
      <p class="subtitle">The standard OAuth 2.0 flow for web and mobile applications.</p>

      <h2>Flow Diagram</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">sequence</span></div>
        <pre>User → Your App:     Click "Sign in"
Your App → Treato ID:   GET /authorize?response_type=code&amp;client_id=...
Treato ID → User:       Show login form
User → Treato ID:       Enter credentials (+ MFA if enabled)
Treato ID → Your App:   Redirect to callback?code=ABC&amp;state=XYZ
Your App → Treato ID:   POST /token (exchange code for tokens)
Treato ID → Your App:   { access_token, id_token, refresh_token }</pre>
      </div>

      <h2>Authorization Request</h2>
      <table class="docs-table">
        <thead><tr><th>Parameter</th><th>Required</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>response_type</code></td><td>Yes</td><td>Must be <code>code</code></td></tr>
          <tr><td><code>client_id</code></td><td>Yes</td><td>Your registered client ID</td></tr>
          <tr><td><code>redirect_uri</code></td><td>Yes</td><td>Must match a registered redirect URI</td></tr>
          <tr><td><code>scope</code></td><td>Yes</td><td>Space-separated scopes (e.g. <code>openid profile email</code>)</td></tr>
          <tr><td><code>state</code></td><td>Recommended</td><td>CSRF protection token — verify on callback</td></tr>
          <tr><td><code>code_challenge</code></td><td>Required for public clients</td><td>PKCE challenge: <code>BASE64URL(SHA256(verifier))</code></td></tr>
          <tr><td><code>code_challenge_method</code></td><td>With code_challenge</td><td>Must be <code>S256</code></td></tr>
          <tr><td><code>nonce</code></td><td>Recommended for OIDC</td><td>Included in ID token for replay protection</td></tr>
        </tbody>
      </table>

      <h2>Token Exchange</h2>
      <p><span class="method method-post">POST</span> <code>/token</code></p>
      <table class="docs-table">
        <thead><tr><th>Parameter</th><th>Required</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>grant_type</code></td><td>Yes</td><td><code>authorization_code</code></td></tr>
          <tr><td><code>code</code></td><td>Yes</td><td>The authorization code from the callback</td></tr>
          <tr><td><code>redirect_uri</code></td><td>Yes</td><td>Must match the authorization request</td></tr>
          <tr><td><code>client_id</code></td><td>Yes</td><td>Your client ID</td></tr>
          <tr><td><code>client_secret</code></td><td>Confidential clients only</td><td>Your client secret</td></tr>
          <tr><td><code>code_verifier</code></td><td>If PKCE was used</td><td>The original random verifier</td></tr>
        </tbody>
      </table>
    `,

    // ==================== PKCE ====================
    pkce: `
      <h1>PKCE (Proof Key for Code Exchange)</h1>
      <p class="subtitle">Required for public clients. Prevents authorization code interception.</p>

      <div class="callout callout-warn"><span class="callout-icon">⚠️</span><div>PKCE is enforced for all public clients. Authorization requests without a code challenge will be rejected.</div></div>

      <h2>How It Works</h2>
      <ol>
        <li>Generate a cryptographically random <code>code_verifier</code> (43-128 characters, A-Z a-z 0-9 -._~)</li>
        <li>Compute <code>code_challenge = BASE64URL(SHA256(code_verifier))</code></li>
        <li>Include <code>code_challenge</code> and <code>code_challenge_method=S256</code> in the <code>/authorize</code> request</li>
        <li>Include <code>code_verifier</code> in the <code>/token</code> request</li>
        <li>Treato ID verifies that <code>SHA256(code_verifier) == code_challenge</code></li>
      </ol>

      <h2>JavaScript Implementation</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">javascript</span><button class="code-block-copy">Copy</button></div>
        <pre>async function generatePKCE() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  const verifier = btoa(String.fromCharCode(...array))
    .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');

  const encoder = new TextEncoder();
  const hash = await crypto.subtle.digest('SHA-256', encoder.encode(verifier));
  const challenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');

  return { verifier, challenge };
}</pre>
      </div>
    `,

    // ==================== CLIENT CREDENTIALS ====================
    'client-credentials': `
      <h1>Client Credentials Grant</h1>
      <p class="subtitle">Machine-to-machine authentication without a user context.</p>

      <p>Use this grant when your backend service needs to call Treato ID APIs on its own behalf, not on behalf of a user.</p>

      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/token \\
  -d "grant_type=client_credentials" \\
  -d "client_id=my-backend" \\
  -d "client_secret=SECRET" \\
  -d "scope=openid"</pre>
      </div>

      <div class="callout callout-info"><span class="callout-icon">ℹ️</span><div>Only confidential clients can use the client credentials grant. The returned token has no user context (<code>sub</code> claim is the client ID).</div></div>
    `,

    // ==================== DEVICE FLOW ====================
    'device-flow': `
      <h1>Device Authorization Grant</h1>
      <p class="subtitle">RFC 8628 — for devices with limited input (TVs, CLIs, IoT).</p>

      <h2>Flow</h2>
      <ol>
        <li>Device requests a device code from <code>POST /device/code</code></li>
        <li>Device displays the <code>user_code</code> and <code>verification_uri</code> to the user</li>
        <li>User visits the verification URI on their phone/computer and enters the code</li>
        <li>User authenticates and approves the device</li>
        <li>Device polls <code>POST /device/token</code> until authorized</li>
      </ol>

      <h2>Step 1: Request Device Code</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/device/code \\
  -d "client_id=my-tv-app" \\
  -d "scope=openid profile"</pre>
      </div>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
  "user_code": "WDJB-MJHT",
  "verification_uri": "https://id.treato.com/device",
  "expires_in": 1800,
  "interval": 5
}</pre>
      </div>

      <h2>Step 2: Poll for Token</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/device/token \\
  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\
  -d "device_code=GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS" \\
  -d "client_id=my-tv-app"</pre>
      </div>
      <p>While pending, the response will be <code>{"error": "authorization_pending"}</code>. Poll at the specified interval until you get tokens.</p>
    `,

    // ==================== TOKEN EXCHANGE ====================
    'token-exchange': `
      <h1>Token Exchange</h1>
      <p class="subtitle">RFC 8693 — exchange one token for another with different scope or audience.</p>

      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/token \\
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \\
  -d "subject_token=EXISTING_ACCESS_TOKEN" \\
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \\
  -d "scope=openid profile" \\
  -d "client_id=my-app"</pre>
      </div>
      <p>Use cases: microservice-to-microservice delegation, scope downgrading, audience restriction.</p>
    `,

    // ==================== SCOPES ====================
    scopes: `
      <h1>Scopes</h1>
      <p class="subtitle">Control what data your application can access.</p>

      <table class="docs-table">
        <thead><tr><th>Scope</th><th>Claims Granted</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>openid</code></td><td><code>sub</code></td><td>Required for OIDC. Returns an ID token with the user's unique identifier.</td></tr>
          <tr><td><code>profile</code></td><td><code>name</code>, <code>picture</code></td><td>User's display name and avatar URL.</td></tr>
          <tr><td><code>email</code></td><td><code>email</code>, <code>email_verified</code></td><td>User's email address and verification status.</td></tr>
          <tr><td><code>offline_access</code></td><td>—</td><td>Issues a refresh token for long-lived sessions.</td></tr>
        </tbody>
      </table>

      <h2>Incremental Consent</h2>
      <p>If your app initially requests <code>openid profile</code> and later needs <code>email</code>, send a new authorization request with all desired scopes. Treato ID will only prompt the user to approve the new scopes — previously granted scopes are remembered.</p>
    `,

    // ==================== API: AUTH ====================
    'api-auth': `
      <h1>Authentication API</h1>
      <p class="subtitle">Direct authentication endpoints for first-party applications.</p>

      <h2>Register</h2>
      <p><span class="method method-post">POST</span> <code>/register</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "email": "user@example.com",
  "password": "SecurePass123",
  "name": "Jane Doe"
}</pre>
      </div>
      <p>Returns access token, refresh token, and user profile. A verification email is sent automatically.</p>

      <h2>Login</h2>
      <p><span class="method method-post">POST</span> <code>/login</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "email": "user@example.com",
  "password": "SecurePass123"
}</pre>
      </div>
      <p>If 2FA is enabled, returns <code>{"requires_mfa": true, "mfa_token": "...", "methods": ["totp", "passkey"]}</code> instead of tokens.</p>

      <h2>MFA Verification</h2>
      <p><span class="method method-post">POST</span> <code>/login/mfa</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "mfa_token": "token-from-login",
  "code": "123456",
  "method": "totp"
}</pre>
      </div>
      <p>Methods: <code>totp</code> (authenticator app), <code>backup</code> (backup code). For passkey MFA, use the passkey endpoints below.</p>

      <h2>Passkey MFA</h2>
      <p><span class="method method-post">POST</span> <code>/login/mfa/passkey/start</code> — Start passkey challenge</p>
      <p><span class="method method-post">POST</span> <code>/login/mfa/passkey/finish</code> — Complete passkey challenge</p>

      <h2>Passwordless Passkey Login</h2>
      <p><span class="method method-post">POST</span> <code>/login/passkey/start</code> — Start passkey authentication</p>
      <p><span class="method method-post">POST</span> <code>/login/passkey/finish</code> — Complete and get tokens</p>

      <h2>Phone OTP</h2>
      <p><span class="method method-post">POST</span> <code>/phone/otp/request</code> — Send OTP via SMS</p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{ "phone": "+919876543210" }</pre>
      </div>
      <p><span class="method method-post">POST</span> <code>/phone/otp/verify</code> — Verify OTP and get tokens</p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{ "phone": "+919876543210", "code": "123456" }</pre>
      </div>

      <h2>Logout</h2>
      <p><span class="method method-post">POST</span> <code>/logout</code></p>
      <p>Send the access token in the <code>Authorization</code> header. Invalidates the session.</p>

      <h2>Refresh Token</h2>
      <p><span class="method method-post">POST</span> <code>/refresh</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{ "refresh_token": "your-refresh-token" }</pre>
      </div>
      <p>Returns new access token and rotated refresh token.</p>

      <h2>Password Reset</h2>
      <p><span class="method method-post">POST</span> <code>/password/reset/request</code> — Send reset email</p>
      <p><span class="method method-get">GET</span> <code>/password/reset/:token/validate</code> — Check if token is valid</p>
      <p><span class="method method-post">POST</span> <code>/password/reset/:token</code> — Set new password</p>
    `,

    // ==================== API: TOKENS ====================
    'api-tokens': `
      <h1>Token API</h1>
      <p class="subtitle">Token endpoint, introspection, and revocation.</p>

      <h2>Token Endpoint</h2>
      <p><span class="method method-post">POST</span> <code>/token</code></p>
      <p>Supports multiple grant types:</p>
      <table class="docs-table">
        <thead><tr><th>Grant Type</th><th>Value</th></tr></thead>
        <tbody>
          <tr><td>Authorization Code</td><td><code>authorization_code</code></td></tr>
          <tr><td>Refresh Token</td><td><code>refresh_token</code></td></tr>
          <tr><td>Client Credentials</td><td><code>client_credentials</code></td></tr>
          <tr><td>Device Code</td><td><code>urn:ietf:params:oauth:grant-type:device_code</code></td></tr>
          <tr><td>Token Exchange</td><td><code>urn:ietf:params:oauth:grant-type:token-exchange</code></td></tr>
        </tbody>
      </table>

      <h2>Token Introspection</h2>
      <p><span class="method method-post">POST</span> <code>/token/introspect</code> — <a href="https://datatracker.ietf.org/doc/html/rfc7662" target="_blank">RFC 7662</a></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/token/introspect \\
  -d "token=ACCESS_TOKEN"</pre>
      </div>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "active": true,
  "scope": "openid profile email",
  "client_id": "my-app",
  "username": "jane@example.com",
  "token_type": "access_token",
  "exp": 1700000000,
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "iss": "https://accounts.yourdomain.com"
}</pre>
      </div>

      <h2>Token Revocation</h2>
      <p><span class="method method-post">POST</span> <code>/token/revoke</code> — <a href="https://datatracker.ietf.org/doc/html/rfc7009" target="_blank">RFC 7009</a></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">bash</span><button class="code-block-copy">Copy</button></div>
        <pre>curl -X POST https://id.treato.com/token/revoke \\
  -d "token=REFRESH_TOKEN"</pre>
      </div>
      <p>Always returns <code>200 OK</code> per the RFC, regardless of whether the token existed.</p>
    `,

    // ==================== API: ACCOUNT ====================
    'api-account': `
      <h1>Account API</h1>
      <p class="subtitle">User profile and account management. All endpoints require authentication.</p>

      <h2>Get Profile</h2>
      <p><span class="method method-get">GET</span> <code>/profile</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "id": "550e8400-...",
  "email": "jane@example.com",
  "email_verified": true,
  "name": "Jane Doe",
  "phone": "+919876543210",
  "role": "user",
  "created_at": "2025-01-15T10:30:00Z",
  "totp_enabled": true,
  "passkey_count": 2,
  "recovery_email": "backup@example.com",
  "recovery_email_verified": true,
  "security_alerts": {
    "new_device_login": true,
    "password_changed": true,
    "two_factor_changed": true,
    "new_app_authorized": true
  }
}</pre>
      </div>

      <h2>Update Profile</h2>
      <p><span class="method method-put">PUT</span> <code>/profile</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "name": "Jane Smith",
  "recovery_email": "backup@example.com",
  "security_alerts": {
    "new_device_login": true,
    "password_changed": true,
    "two_factor_changed": false,
    "new_app_authorized": true
  }
}</pre>
      </div>

      <h2>Change Password</h2>
      <p><span class="method method-put">PUT</span> <code>/password</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "current_password": "OldPass123",
  "new_password": "NewSecurePass456"
}</pre>
      </div>

      <h2>Change Email</h2>
      <p><span class="method method-post">POST</span> <code>/account/email/change</code> — Request email change (sends verification to new email)</p>
      <p><span class="method method-post">POST</span> <code>/account/email/change/:token</code> — Confirm email change</p>

      <h2>Export Data (GDPR)</h2>
      <p><span class="method method-get">GET</span> <code>/account/export</code></p>
      <p>Returns all user data as JSON — profile, sessions, connected apps, login history.</p>

      <h2>Delete Account</h2>
      <p><span class="method method-delete">DELETE</span> <code>/account</code></p>
      <div class="callout callout-warn"><span class="callout-icon">⚠️</span><div>Permanently deletes the account and all associated data. This cannot be undone.</div></div>

      <h2>Account Activity</h2>
      <p><span class="method method-get">GET</span> <code>/account/activity</code></p>
      <p>Returns a Google-style security activity timeline — logins, password changes, 2FA events, etc.</p>

      <h2>Account Recovery</h2>
      <p><span class="method method-post">POST</span> <code>/account/recover</code> — Request recovery (sends link to recovery email)</p>
      <p><span class="method method-post">POST</span> <code>/account/recover/:token</code> — Complete recovery (set new password)</p>

      <h2>API Keys</h2>
      <p><span class="method method-post">POST</span> <code>/account/api-keys</code> — Create API key</p>
      <p><span class="method method-get">GET</span> <code>/account/api-keys</code> — List API keys</p>
      <p><span class="method method-delete">DELETE</span> <code>/account/api-keys/:id</code> — Revoke API key</p>
    `,

    // ==================== API: 2FA ====================
    'api-2fa': `
      <h1>Two-Factor Authentication API</h1>
      <p class="subtitle">TOTP, passkeys, and backup codes. All endpoints require authentication.</p>

      <h2>TOTP (Authenticator App)</h2>
      <p><span class="method method-post">POST</span> <code>/2fa/totp/setup</code> — Generate TOTP secret and QR code URI</p>
      <p><span class="method method-post">POST</span> <code>/2fa/totp/enable</code> — Enable TOTP (requires verification code)</p>
      <p><span class="method method-get">GET</span> <code>/2fa/totp/status</code> — Check if TOTP is enabled</p>
      <p><span class="method method-delete">DELETE</span> <code>/2fa/totp</code> — Disable TOTP</p>

      <h3>Setup Flow</h3>
      <ol>
        <li>Call <code>POST /2fa/totp/setup</code> — returns <code>secret</code> and <code>otpauth_uri</code></li>
        <li>Display QR code from the <code>otpauth_uri</code></li>
        <li>User scans with authenticator app and enters the 6-digit code</li>
        <li>Call <code>POST /2fa/totp/enable</code> with <code>{"code": "123456"}</code></li>
        <li>Response includes backup codes — display them once</li>
      </ol>

      <h2>Passkeys (WebAuthn)</h2>
      <p><span class="method method-post">POST</span> <code>/2fa/passkey/register/start</code> — Start registration ceremony</p>
      <p><span class="method method-post">POST</span> <code>/2fa/passkey/register/finish</code> — Complete registration</p>
      <p><span class="method method-get">GET</span> <code>/2fa/passkeys</code> — List registered passkeys</p>
      <p><span class="method method-delete">DELETE</span> <code>/2fa/passkeys/:id</code> — Delete a passkey</p>

      <h2>Backup Codes</h2>
      <p><span class="method method-post">POST</span> <code>/2fa/backup/regenerate</code> — Generate new set of backup codes</p>
      <p><span class="method method-get">GET</span> <code>/2fa/backup/count</code> — Get remaining backup code count</p>
      <div class="callout callout-tip"><span class="callout-icon">💡</span><div>Backup codes are generated automatically when TOTP is enabled. Each code can only be used once.</div></div>
    `,

    // ==================== API: SESSIONS ====================
    'api-sessions': `
      <h1>Sessions API</h1>
      <p class="subtitle">Manage active sessions and trusted devices. All endpoints require authentication.</p>

      <h2>Sessions</h2>
      <p><span class="method method-get">GET</span> <code>/sessions</code> — List active sessions</p>
      <p><span class="method method-delete">DELETE</span> <code>/sessions/:id</code> — Revoke a specific session</p>
      <p><span class="method method-post">POST</span> <code>/sessions/revoke-all</code> — Revoke all other sessions</p>

      <h2>Login History</h2>
      <p><span class="method method-get">GET</span> <code>/security/login-history</code></p>
      <p>Returns recent login attempts with IP address, user agent, timestamp, and success/failure status.</p>

      <h2>Trusted Devices</h2>
      <p><span class="method method-get">GET</span> <code>/account/devices</code> — List trusted devices</p>
      <p><span class="method method-delete">DELETE</span> <code>/account/devices/:device_id</code> — Remove a trusted device</p>
      <p><span class="method method-post">POST</span> <code>/account/devices/revoke-all</code> — Revoke all trusted devices</p>
      <p>Trusted devices skip 2FA for 30 days. Users can trust a device during MFA verification.</p>

      <h2>Connected Apps</h2>
      <p><span class="method method-get">GET</span> <code>/apps</code> — List OAuth apps with access to the account</p>
      <p><span class="method method-delete">DELETE</span> <code>/apps/:client_id</code> — Revoke an app's access</p>
    `,

    // ==================== API: CLIENTS ====================
    'api-clients': `
      <h1>Client Management API</h1>
      <p class="subtitle">Register and manage OAuth 2.0 clients.</p>

      <h2>Static Registration</h2>
      <p><span class="method method-post">POST</span> <code>/clients</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "client_id": "my-app",
  "name": "My Application",
  "redirect_uris": ["https://myapp.com/callback"],
  "scopes": ["openid", "profile", "email"],
  "client_type": "public",
  "logo_url": "https://myapp.com/logo.png",
  "description": "My awesome application",
  "privacy_policy_url": "https://myapp.com/privacy",
  "terms_url": "https://myapp.com/terms",
  "allowed_origins": ["https://myapp.com"]
}</pre>
      </div>

      <h2>Dynamic Registration (RFC 7591)</h2>
      <p><span class="method method-post">POST</span> <code>/clients/register</code></p>
      <p>Follows the RFC 7591 standard. Accepts <code>client_name</code>, <code>redirect_uris</code>, <code>grant_types</code>, <code>response_types</code>, <code>token_endpoint_auth_method</code>.</p>

      <h2>List Clients</h2>
      <p><span class="method method-get">GET</span> <code>/clients</code></p>

      <h2>Get Client</h2>
      <p><span class="method method-get">GET</span> <code>/clients/:client_id</code></p>

      <h2>Delete Client</h2>
      <p><span class="method method-delete">DELETE</span> <code>/clients/:client_id</code></p>

      <h2>Pushed Authorization Requests (RFC 9126)</h2>
      <p><span class="method method-post">POST</span> <code>/par</code></p>
      <p>Push authorization parameters to Treato ID and get a <code>request_uri</code> to use in the <code>/authorize</code> call. Useful for keeping authorization parameters confidential.</p>
    `,

    // ==================== API: ORGANIZATIONS ====================
    'api-organizations': `
      <h1>Organizations API</h1>
      <p class="subtitle">Multi-tenant organization management with SSO. All endpoints require authentication.</p>

      <h2>Organizations</h2>
      <p><span class="method method-post">POST</span> <code>/organizations</code> — Create organization</p>
      <p><span class="method method-get">GET</span> <code>/organizations</code> — List user's organizations</p>
      <p><span class="method method-get">GET</span> <code>/organizations/:org_id</code> — Get organization details</p>
      <p><span class="method method-put">PUT</span> <code>/organizations/:org_id</code> — Update organization</p>
      <p><span class="method method-delete">DELETE</span> <code>/organizations/:org_id</code> — Delete organization</p>

      <h2>SSO Configuration</h2>
      <p><span class="method method-get">GET</span> <code>/organizations/:org_id/sso</code> — Get SSO config</p>
      <p><span class="method method-post">POST</span> <code>/organizations/:org_id/sso/saml</code> — Configure SAML SSO</p>
      <p><span class="method method-post">POST</span> <code>/organizations/:org_id/sso/oidc</code> — Configure OIDC SSO</p>
      <p><span class="method method-delete">DELETE</span> <code>/organizations/:org_id/sso</code> — Remove SSO</p>

      <h2>Domain Verification</h2>
      <p><span class="method method-get">GET</span> <code>/organizations/:org_id/domains</code> — List domains</p>
      <p><span class="method method-post">POST</span> <code>/organizations/:org_id/domains</code> — Add domain</p>
      <p><span class="method method-post">POST</span> <code>/organizations/:org_id/domains/:id/verify</code> — Verify domain (DNS TXT record)</p>

      <h2>Members</h2>
      <p><span class="method method-get">GET</span> <code>/organizations/:org_id/members</code> — List members</p>
      <p><span class="method method-post">POST</span> <code>/organizations/:org_id/members</code> — Add member</p>
      <p><span class="method method-put">PUT</span> <code>/organizations/:org_id/members/:user_id</code> — Update role</p>
      <p><span class="method method-delete">DELETE</span> <code>/organizations/:org_id/members/:user_id</code> — Remove member</p>

      <h2>SSO Login (Public)</h2>
      <p><span class="method method-get">GET</span> <code>/sso/:org_slug/login</code> — Initiate SSO login</p>
      <p><span class="method method-post">POST</span> <code>/sso/saml/:org_slug/acs</code> — SAML assertion consumer</p>
      <p><span class="method method-get">GET</span> <code>/sso/oidc/:org_slug/callback</code> — OIDC SSO callback</p>
    `,

    // ==================== API: ADMIN ====================
    'api-admin': `
      <h1>Admin API</h1>
      <p class="subtitle">User management and system administration. Requires admin role.</p>

      <h2>User Management</h2>
      <p><span class="method method-get">GET</span> <code>/admin/users</code> — List all users (paginated)</p>
      <p><span class="method method-get">GET</span> <code>/admin/users/:id</code> — Get user details</p>
      <p><span class="method method-delete">DELETE</span> <code>/admin/users/:id</code> — Delete user</p>
      <p><span class="method method-put">PUT</span> <code>/admin/users/:id/status</code> — Suspend/activate user</p>
      <p><span class="method method-put">PUT</span> <code>/admin/users/:id/role</code> — Change user role (user/admin/superadmin)</p>
      <p><span class="method method-post">POST</span> <code>/admin/users/:id/unlock</code> — Unlock locked account</p>

      <h2>Audit Logs</h2>
      <p><span class="method method-get">GET</span> <code>/admin/audit</code> — View audit logs</p>
      <p><span class="method method-get">GET</span> <code>/admin/audit/export?format=csv</code> — Export as CSV</p>
      <p><span class="method method-get">GET</span> <code>/admin/audit/export?format=json</code> — Export as JSON</p>

      <h2>System Stats</h2>
      <p><span class="method method-get">GET</span> <code>/admin/stats</code></p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "total_users": 1250,
  "active_sessions": 340,
  "registered_clients": 12
}</pre>
      </div>

      <h2>Prometheus Metrics</h2>
      <p><span class="method method-get">GET</span> <code>/metrics</code> (public)</p>
      <p>Exposes Prometheus-compatible metrics for monitoring.</p>
    `,

    // ==================== GUIDE: NEXT.JS ====================
    'guide-nextjs': `
      <h1>Next.js Integration</h1>
      <p class="subtitle">Server-side OAuth with Next.js App Router.</p>

      <h2>Setup</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">env</span></div>
        <pre>TREATO_ID_URL=https://accounts.yourdomain.com
TREATO_ID_CLIENT_ID=my-nextjs-app
TREATO_ID_CLIENT_SECRET=your-client-secret
TREATO_ID_REDIRECT_URI=http://localhost:3000/api/auth/callback</pre>
      </div>

      <h2>Login Route</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">typescript</span><button class="code-block-copy">Copy</button></div>
        <pre>// app/api/auth/login/route.ts
import { NextResponse } from 'next/server';
import { cookies } from 'next/headers';

export async function GET() {
  const state = crypto.randomUUID();
  const cookieStore = await cookies();
  cookieStore.set('oauth_state', state, { httpOnly: true, maxAge: 600 });

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: process.env.TREATO_ID_CLIENT_ID!,
    redirect_uri: process.env.TREATO_ID_REDIRECT_URI!,
    scope: 'openid profile email offline_access',
    state,
  });

  return NextResponse.redirect(
    \`\${process.env.TREATO_ID_URL}/authorize?\${params}\`
  );
}</pre>
      </div>

      <h2>Callback Route</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">typescript</span><button class="code-block-copy">Copy</button></div>
        <pre>// app/api/auth/callback/route.ts
import { NextRequest, NextResponse } from 'next/server';
import { cookies } from 'next/headers';

export async function GET(req: NextRequest) {
  const code = req.nextUrl.searchParams.get('code');
  const state = req.nextUrl.searchParams.get('state');
  const cookieStore = await cookies();
  const savedState = cookieStore.get('oauth_state')?.value;

  if (state !== savedState) {
    return NextResponse.json({ error: 'State mismatch' }, { status: 400 });
  }

  // Exchange code for tokens
  const tokenRes = await fetch(\`\${process.env.TREATO_ID_URL}/token\`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: code!,
      redirect_uri: process.env.TREATO_ID_REDIRECT_URI!,
      client_id: process.env.TREATO_ID_CLIENT_ID!,
      client_secret: process.env.TREATO_ID_CLIENT_SECRET!,
    }),
  });

  const tokens = await tokenRes.json();

  // Get user info
  const userRes = await fetch(\`\${process.env.TREATO_ID_URL}/userinfo\`, {
    headers: { Authorization: \`Bearer \${tokens.access_token}\` },
  });
  const user = await userRes.json();

  // Set session cookie
  cookieStore.set('session', JSON.stringify({
    user,
    access_token: tokens.access_token,
    refresh_token: tokens.refresh_token,
  }), { httpOnly: true, secure: true, maxAge: 86400 });

  return NextResponse.redirect(new URL('/dashboard', req.url));
}</pre>
      </div>
    `,

    // ==================== GUIDE: SPA ====================
    'guide-spa': `
      <h1>React SPA Integration</h1>
      <p class="subtitle">Public client with PKCE for single-page applications.</p>

      <h2>Auth Utility</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">typescript</span><button class="code-block-copy">Copy</button></div>
        <pre>// src/lib/auth.ts
const TREATO_ID_URL = import.meta.env.VITE_TREATO_ID_URL;
const CLIENT_ID = import.meta.env.VITE_TREATO_ID_CLIENT_ID;

async function generatePKCE() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  const verifier = btoa(String.fromCharCode(...array))
    .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');

  const hash = await crypto.subtle.digest(
    'SHA-256', new TextEncoder().encode(verifier)
  );
  const challenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');

  return { verifier, challenge };
}

export async function login() {
  const { verifier, challenge } = await generatePKCE();
  const state = crypto.randomUUID();

  sessionStorage.setItem('pkce_verifier', verifier);
  sessionStorage.setItem('oauth_state', state);

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: window.location.origin + '/callback',
    scope: 'openid profile email',
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });

  window.location.href = \`\${TREATO_ID_URL}/authorize?\${params}\`;
}

export async function handleCallback(): Promise&lt;TokenResponse&gt; {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code')!;
  const state = params.get('state');

  if (state !== sessionStorage.getItem('oauth_state')) {
    throw new Error('State mismatch — possible CSRF attack');
  }

  const res = await fetch(\`\${TREATO_ID_URL}/token\`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: window.location.origin + '/callback',
      client_id: CLIENT_ID,
      code_verifier: sessionStorage.getItem('pkce_verifier')!,
    }),
  });

  sessionStorage.removeItem('pkce_verifier');
  sessionStorage.removeItem('oauth_state');

  return res.json();
}</pre>
      </div>
    `,

    // ==================== GUIDE: MOBILE ====================
    'guide-mobile': `
      <h1>Mobile Integration (Expo)</h1>
      <p class="subtitle">React Native / Expo with AuthSession and PKCE.</p>

      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">typescript</span><button class="code-block-copy">Copy</button></div>
        <pre>// src/lib/auth.ts
import * as AuthSession from 'expo-auth-session';

const TREATO_ID_URL = process.env.EXPO_PUBLIC_TREATO_ID_URL;

const discovery: AuthSession.DiscoveryDocument = {
  authorizationEndpoint: \`\${TREATO_ID_URL}/authorize\`,
  tokenEndpoint: \`\${TREATO_ID_URL}/token\`,
  userInfoEndpoint: \`\${TREATO_ID_URL}/userinfo\`,
};

const redirectUri = AuthSession.makeRedirectUri({ scheme: 'myapp' });

export function useTreatoAuth() {
  const [request, response, promptAsync] = AuthSession.useAuthRequest(
    {
      clientId: 'my-mobile-app',
      scopes: ['openid', 'profile', 'email', 'offline_access'],
      redirectUri,
      usePKCE: true,
    },
    discovery
  );

  const login = async () => {
    const result = await promptAsync();
    if (result.type === 'success') {
      const { code } = result.params;
      // Exchange code for tokens using request.codeVerifier
      const tokens = await exchangeCode(code, request!.codeVerifier!);
      return tokens;
    }
    return null;
  };

  return { login, isReady: !!request };
}

async function exchangeCode(code: string, codeVerifier: string) {
  const res = await fetch(\`\${TREATO_ID_URL}/token\`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: 'my-mobile-app',
      code_verifier: codeVerifier,
    }).toString(),
  });
  return res.json();
}</pre>
      </div>
    `,

    // ==================== GUIDE: GO ====================
    'guide-go': `
      <h1>Go Backend Integration</h1>
      <p class="subtitle">Server-side OAuth with Go's standard oauth2 package.</p>

      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">go</span><button class="code-block-copy">Copy</button></div>
        <pre>package main

import (
    "context"
    "net/http"
    "golang.org/x/oauth2"
)

var oauthConfig = &amp;oauth2.Config{
    ClientID:     "my-go-app",
    ClientSecret: "secret-from-registration",
    RedirectURL:  "http://localhost:8080/callback",
    Scopes:       []string{"openid", "profile", "email"},
    Endpoint: oauth2.Endpoint{
        AuthURL:  "https://accounts.yourdomain.com/authorize",
        TokenURL: "https://accounts.yourdomain.com/token",
    },
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
    state := generateRandomState() // Store in session
    url := oauthConfig.AuthCodeURL(state)
    http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}

func handleCallback(w http.ResponseWriter, r *http.Request) {
    // Verify state matches session
    code := r.URL.Query().Get("code")
    token, err := oauthConfig.Exchange(context.Background(), code)
    if err != nil {
        http.Error(w, "Token exchange failed", 500)
        return
    }

    // token.AccessToken — use for API calls
    // token.Extra("id_token") — OIDC identity token
    // token.RefreshToken — for refreshing

    // Get user info
    client := oauthConfig.Client(context.Background(), token)
    resp, _ := client.Get("https://accounts.yourdomain.com/userinfo")
    // Parse user info from resp.Body
}</pre>
      </div>
    `,

    // ==================== GUIDE: WEBHOOKS ====================
    'guide-webhooks': `
      <h1>Webhooks</h1>
      <p class="subtitle">Get notified about events in real-time.</p>

      <h2>Event Types</h2>
      <table class="docs-table">
        <thead><tr><th>Event</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>user.created</code></td><td>New user registered</td></tr>
          <tr><td><code>user.login</code></td><td>User logged in</td></tr>
          <tr><td><code>user.logout</code></td><td>User logged out</td></tr>
          <tr><td><code>password.changed</code></td><td>Password was changed</td></tr>
          <tr><td><code>2fa.enabled</code></td><td>Two-factor authentication enabled</td></tr>
          <tr><td><code>2fa.disabled</code></td><td>Two-factor authentication disabled</td></tr>
          <tr><td><code>token.issued</code></td><td>OAuth token issued to a client</td></tr>
          <tr><td><code>sso.login</code></td><td>User logged in via SSO</td></tr>
        </tbody>
      </table>

      <h2>Payload Format</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">json</span></div>
        <pre>{
  "id": "evt_abc123",
  "event_type": "user.login",
  "timestamp": "2025-01-15T10:30:00Z",
  "attempt": 1,
  "data": {
    "user_id": "550e8400-...",
    "ip_address": "203.0.113.1",
    "user_agent": "Mozilla/5.0..."
  }
}</pre>
      </div>

      <h2>Signature Verification</h2>
      <p>Every webhook includes an <code>X-Treato-Signature</code> header with an HMAC-SHA256 signature of the payload body.</p>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">typescript</span><button class="code-block-copy">Copy</button></div>
        <pre>import { createHmac } from 'crypto';

function verifyWebhook(payload: string, signature: string, secret: string): boolean {
  const expected = createHmac('sha256', secret)
    .update(payload)
    .digest('hex');
  const provided = signature.replace('sha256=', '');
  return crypto.timingSafeEqual(
    Buffer.from(expected),
    Buffer.from(provided)
  );
}</pre>
      </div>

      <h2>Headers</h2>
      <table class="docs-table">
        <thead><tr><th>Header</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>X-Treato-Signature</code></td><td><code>sha256=HMAC_HEX</code></td></tr>
          <tr><td><code>X-Treato-Event</code></td><td>Event type (e.g. <code>user.login</code>)</td></tr>
          <tr><td><code>X-Treato-Delivery</code></td><td>Unique delivery ID</td></tr>
        </tbody>
      </table>

      <h2>Retry Policy</h2>
      <p>Failed deliveries are retried with exponential backoff (2s, 4s, 8s...) up to the configured max retries. Configure via <code>config.toml</code>.</p>
    `,

    // ==================== SECURITY ====================
    security: `
      <h1>Security</h1>
      <p class="subtitle">Security architecture and best practices.</p>

      <h2>Password Storage</h2>
      <p>All passwords are hashed with <strong>Argon2id</strong> — the winner of the Password Hashing Competition. Treato ID never stores plaintext passwords.</p>

      <h2>Token Security</h2>
      <ul>
        <li>Access tokens are JWTs signed with HS256 (configurable persistent secret)</li>
        <li>ID tokens are signed with RS256 (RSA key pair, published via JWKS)</li>
        <li>Refresh tokens are stored as SHA-256 hashes — never in plaintext</li>
        <li>Client secrets are stored as SHA-256 hashes</li>
        <li>Authorization codes are single-use and expire in 10 minutes</li>
      </ul>

      <h2>PKCE Enforcement</h2>
      <p>PKCE (S256) is required for all public clients. This prevents authorization code interception attacks, which are especially relevant for mobile apps and SPAs.</p>

      <h2>Rate Limiting</h2>
      <table class="docs-table">
        <thead><tr><th>Endpoint Category</th><th>Limit</th></tr></thead>
        <tbody>
          <tr><td>Auth endpoints (login, register)</td><td>10 requests/minute</td></tr>
          <tr><td>API endpoints</td><td>1000 requests/minute</td></tr>
          <tr><td>Admin endpoints</td><td>Strict rate limiting</td></tr>
        </tbody>
      </table>

      <h2>Account Lockout</h2>
      <p>After 5 failed login attempts, the account is temporarily locked. Configurable via <code>password_policy</code> in <code>config.toml</code>.</p>

      <h2>Multi-Factor Authentication</h2>
      <ul>
        <li>TOTP (Google Authenticator, Authy, etc.)</li>
        <li>Passkeys / WebAuthn (biometric, hardware keys)</li>
        <li>Backup codes (one-time use)</li>
        <li>Trusted devices (skip MFA for 30 days)</li>
      </ul>

      <h2>Security Headers</h2>
      <p>Treato ID sets strict security headers on all responses: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.</p>

      <h2>Audit Logging</h2>
      <p>All security-sensitive operations are logged: logins, password changes, 2FA changes, admin actions, token issuance. Logs are exportable as CSV or JSON.</p>
    `,

    // ==================== ERRORS ====================
    errors: `
      <h1>Error Codes</h1>
      <p class="subtitle">Standard OAuth 2.0 error responses.</p>

      <h2>Authorization Errors</h2>
      <table class="docs-table">
        <thead><tr><th>Error</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>invalid_request</code></td><td>Missing or invalid parameter</td></tr>
          <tr><td><code>unauthorized_client</code></td><td>Client not authorized for this grant type</td></tr>
          <tr><td><code>access_denied</code></td><td>User denied the authorization request</td></tr>
          <tr><td><code>unsupported_response_type</code></td><td>Response type not supported</td></tr>
          <tr><td><code>invalid_scope</code></td><td>Requested scope is invalid or not allowed</td></tr>
          <tr><td><code>server_error</code></td><td>Internal server error</td></tr>
        </tbody>
      </table>

      <h2>Token Errors</h2>
      <table class="docs-table">
        <thead><tr><th>Error</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>invalid_grant</code></td><td>Authorization code is invalid, expired, or already used</td></tr>
          <tr><td><code>invalid_client</code></td><td>Client authentication failed</td></tr>
          <tr><td><code>unsupported_grant_type</code></td><td>Grant type not supported</td></tr>
        </tbody>
      </table>

      <h2>Device Flow Errors</h2>
      <table class="docs-table">
        <thead><tr><th>Error</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td><code>authorization_pending</code></td><td>User hasn't authorized yet — keep polling</td></tr>
          <tr><td><code>slow_down</code></td><td>Polling too fast — increase interval</td></tr>
          <tr><td><code>expired_token</code></td><td>Device code has expired</td></tr>
          <tr><td><code>access_denied</code></td><td>User denied the device</td></tr>
        </tbody>
      </table>

      <h2>HTTP Status Codes</h2>
      <table class="docs-table">
        <thead><tr><th>Status</th><th>Meaning</th></tr></thead>
        <tbody>
          <tr><td><code>200</code></td><td>Success</td></tr>
          <tr><td><code>400</code></td><td>Bad request — check error message</td></tr>
          <tr><td><code>401</code></td><td>Unauthorized — invalid or expired token</td></tr>
          <tr><td><code>403</code></td><td>Forbidden — insufficient permissions</td></tr>
          <tr><td><code>404</code></td><td>Not found</td></tr>
          <tr><td><code>429</code></td><td>Rate limited — slow down</td></tr>
          <tr><td><code>500</code></td><td>Internal server error</td></tr>
        </tbody>
      </table>
    `,

    // ==================== RATE LIMITS ====================
    'rate-limits': `
      <h1>Rate Limits</h1>
      <p class="subtitle">Request limits to protect the service.</p>

      <table class="docs-table">
        <thead><tr><th>Category</th><th>Limit</th><th>Burst</th><th>Endpoints</th></tr></thead>
        <tbody>
          <tr><td>Authentication</td><td>10/min</td><td>5</td><td><code>/login</code>, <code>/register</code>, <code>/password/reset/*</code></td></tr>
          <tr><td>API</td><td>1000/min</td><td>100</td><td>All protected endpoints</td></tr>
          <tr><td>Admin</td><td>Strict</td><td>—</td><td><code>/admin/*</code></td></tr>
        </tbody>
      </table>

      <h2>Rate Limit Headers</h2>
      <p>When rate limited, the response includes:</p>
      <ul>
        <li><code>429 Too Many Requests</code> status code</li>
        <li><code>Retry-After</code> header with seconds to wait</li>
      </ul>

      <h2>Best Practices</h2>
      <ul>
        <li>Cache tokens and reuse them until expiry</li>
        <li>Use refresh tokens instead of re-authenticating</li>
        <li>Implement exponential backoff on 429 responses</li>
        <li>Use token introspection sparingly — validate JWTs locally when possible</li>
      </ul>
    `,

    // ==================== CONFIGURATION ====================
    configuration: `
      <h1>Configuration</h1>
      <p class="subtitle">Server configuration via <code>config.toml</code> and environment variables.</p>

      <h2>Environment Variables</h2>
      <p>Environment variables override <code>config.toml</code> values:</p>
      <table class="docs-table">
        <thead><tr><th>Variable</th><th>Description</th><th>Default</th></tr></thead>
        <tbody>
          <tr><td><code>PORT</code></td><td>Server port</td><td>3005</td></tr>
          <tr><td><code>HOST</code></td><td>Bind address</td><td>0.0.0.0 (if PORT set)</td></tr>
          <tr><td><code>BASE_URL</code></td><td>Public URL for WebAuthn and emails</td><td>http://localhost:3005</td></tr>
          <tr><td><code>RUST_LOG</code></td><td>Log level</td><td>info,treato_id=debug</td></tr>
          <tr><td><code>SMTP_HOST</code></td><td>SMTP server</td><td>—</td></tr>
          <tr><td><code>SMTP_PORT</code></td><td>SMTP port</td><td>587</td></tr>
          <tr><td><code>SMTP_USERNAME</code></td><td>SMTP username</td><td>—</td></tr>
          <tr><td><code>SMTP_PASSWORD</code></td><td>SMTP password</td><td>—</td></tr>
          <tr><td><code>SMTP_FROM_EMAIL</code></td><td>From email address</td><td>noreply@treato.com</td></tr>
        </tbody>
      </table>

      <h2>config.toml Sections</h2>
      <div class="code-block">
        <div class="code-block-header"><span class="code-block-lang">toml</span></div>
        <pre>[server]
host = "127.0.0.1"
port = 3005

[storage]
path = "./data"

[jwt]
issuer = "https://accounts.yourdomain.com"
access_token_ttl_secs = 900      # 15 minutes
refresh_token_ttl_secs = 2592000 # 30 days

[keys]
hs256_secret_path = "./data/hs256.key"
rsa_private_key_path = "./data/rsa_private.pem"
rsa_public_key_path = "./data/rsa_public.pem"

[cors]
allowed_origins = ["https://myapp.com"]
max_age_secs = 86400

[password_policy]
min_length = 8
require_uppercase = true
require_lowercase = true
require_digit = true
max_failed_attempts = 5
lockout_duration_secs = 900

[retention]
expired_session_days = 30
temp_data_days = 7
cleanup_interval_hours = 24</pre>
      </div>
    `,
  };

  // ==================== Rendering ====================
  const main = document.getElementById('docs-main');
  const sidebar = document.getElementById('docs-sidebar');
  const sidebarToggle = document.getElementById('sidebar-toggle');
  const sidebarLinks = sidebar.querySelectorAll('.docs-sidebar-link');

  function renderSection(id) {
    const html = sections[id];
    if (!html) return;

    main.innerHTML = '<div class="docs-section active">' + html + '</div>';
    window.scrollTo(0, 0);

    // Update active sidebar link
    sidebarLinks.forEach(function(link) {
      link.classList.toggle('active', link.getAttribute('data-section') === id);
    });

    // Close mobile sidebar
    sidebar.classList.remove('open');

    // Wire up copy buttons
    main.querySelectorAll('.code-block-copy').forEach(function(btn) {
      btn.addEventListener('click', function() {
        var pre = btn.closest('.code-block').querySelector('pre');
        navigator.clipboard.writeText(pre.textContent).then(function() {
          btn.textContent = 'Copied!';
          setTimeout(function() { btn.textContent = 'Copy'; }, 1500);
        });
      });
    });
  }

  // Sidebar navigation
  sidebarLinks.forEach(function(link) {
    link.addEventListener('click', function(e) {
      e.preventDefault();
      var section = link.getAttribute('data-section');
      history.pushState(null, '', '/docs#' + section);
      renderSection(section);
    });
  });

  // Mobile sidebar toggle
  sidebarToggle.addEventListener('click', function() {
    sidebar.classList.toggle('open');
  });

  // Close sidebar on outside click (mobile)
  document.addEventListener('click', function(e) {
    if (window.innerWidth <= 900 && sidebar.classList.contains('open')) {
      if (!sidebar.contains(e.target) && e.target !== sidebarToggle && !sidebarToggle.contains(e.target)) {
        sidebar.classList.remove('open');
      }
    }
  });

  // Handle hash navigation
  function navigateFromHash() {
    var hash = window.location.hash.replace('#', '');
    if (hash && sections[hash]) {
      renderSection(hash);
    } else {
      renderSection('overview');
    }
  }

  window.addEventListener('hashchange', navigateFromHash);

  // Initial render
  navigateFromHash();

})();
