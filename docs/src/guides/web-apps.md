# Web Application Integration

Sign people in to your web application with Lullaby.

## Overview

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   Browser   │────>│  Your App   │────>│   Lullaby    │
│             │<────│  (Backend)  │<────│             │
└─────────────┘     └─────────────┘     └─────────────┘
```

## OAuth 2.0 + PKCE Flow

Recommended for all web apps (SPAs and server-rendered).

### Step 1: Generate PKCE Challenge

```javascript
// Generate random code verifier
function generateCodeVerifier() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  return base64UrlEncode(array);
}

// Create SHA256 challenge
async function generateCodeChallenge(verifier) {
  const encoder = new TextEncoder();
  const data = encoder.encode(verifier);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(hash));
}

function base64UrlEncode(buffer) {
  return btoa(String.fromCharCode(...buffer))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}
```

### Step 2: Redirect to Authorization

```javascript
async function login() {
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = await generateCodeChallenge(codeVerifier);
  const state = generateCodeVerifier(); // Random state for CSRF
  
  // Store for later
  sessionStorage.setItem('code_verifier', codeVerifier);
  sessionStorage.setItem('oauth_state', state);
  
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: 'your-client-id',
    redirect_uri: 'https://yourapp.com/callback',
    scope: 'openid profile email',
    state: state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  });
  
  window.location.href = `https://auth.example.com/authorize?${params}`;
}
```

### Step 3: Handle Callback

```javascript
async function handleCallback() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  const state = params.get('state');
  
  // Verify state
  if (state !== sessionStorage.getItem('oauth_state')) {
    throw new Error('Invalid state');
  }
  
  const codeVerifier = sessionStorage.getItem('code_verifier');
  
  // Exchange code for tokens
  const response = await fetch('https://auth.example.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: code,
      redirect_uri: 'https://yourapp.com/callback',
      client_id: 'your-client-id',
      code_verifier: codeVerifier
    })
  });
  
  const tokens = await response.json();
  
  // Store tokens securely
  localStorage.setItem('access_token', tokens.access_token);
  localStorage.setItem('refresh_token', tokens.refresh_token);
  
  // Clean up
  sessionStorage.removeItem('code_verifier');
  sessionStorage.removeItem('oauth_state');
}
```

### Step 4: Make Authenticated Requests

```javascript
async function fetchWithAuth(url, options = {}) {
  let accessToken = localStorage.getItem('access_token');
  
  const response = await fetch(url, {
    ...options,
    headers: {
      ...options.headers,
      'Authorization': `Bearer ${accessToken}`
    }
  });
  
  // Handle token expiry
  if (response.status === 401) {
    accessToken = await refreshToken();
    return fetch(url, {
      ...options,
      headers: {
        ...options.headers,
        'Authorization': `Bearer ${accessToken}`
      }
    });
  }
  
  return response;
}

async function refreshToken() {
  const refreshToken = localStorage.getItem('refresh_token');
  
  const response = await fetch('https://auth.example.com/refresh', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh_token: refreshToken })
  });
  
  const tokens = await response.json();
  
  localStorage.setItem('access_token', tokens.access_token);
  localStorage.setItem('refresh_token', tokens.refresh_token);
  
  return tokens.access_token;
}
```

## React Example

```jsx
// AuthContext.js
import { createContext, useContext, useState, useEffect } from 'react';

const AuthContext = createContext();

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const token = localStorage.getItem('access_token');
    if (token) {
      fetchUser(token).then(setUser).finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  async function fetchUser(token) {
    const res = await fetch('https://auth.example.com/userinfo', {
      headers: { 'Authorization': `Bearer ${token}` }
    });
    if (res.ok) return res.json();
    return null;
  }

  function login() {
    // Redirect to Lullaby
  }

  function logout() {
    localStorage.removeItem('access_token');
    localStorage.removeItem('refresh_token');
    setUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
```

## Node.js Backend

For server-rendered apps with confidential clients:

```javascript
const express = require('express');
const { Issuer } = require('openid-client');

const app = express();

let client;

async function initOIDC() {
  const issuer = await Issuer.discover('https://auth.example.com');
  client = new issuer.Client({
    client_id: 'your-client-id',
    client_secret: 'your-client-secret',
    redirect_uris: ['https://yourapp.com/callback'],
    response_types: ['code']
  });
}

app.get('/login', (req, res) => {
  const url = client.authorizationUrl({
    scope: 'openid profile email',
    state: generateState()
  });
  res.redirect(url);
});

app.get('/callback', async (req, res) => {
  const params = client.callbackParams(req);
  const tokenSet = await client.callback('https://yourapp.com/callback', params);
  
  req.session.tokens = tokenSet;
  req.session.user = tokenSet.claims();
  
  res.redirect('/');
});

initOIDC().then(() => app.listen(3000));
```

## Sign-up with an email code (passwordless)

When the app's client has `passwordless_sign_up` (see [OAuth clients](../advanced/custom-clients.md#passwordless-sign-up)),
the hosted sign-in page lets someone new create an account with only the code sent to their address:

1. The identifier step calls `/identify` with the authorize request's `client_id`. An unknown address comes back as
   `new_user` with `passwordless_sign_up: true`, so the page sends a code (`POST /email/otp/send` with `client_id`)
   instead of offering a password sign-up.
2. The person enters the code; `POST /email/otp/verify` (with `client_id`) creates the account and answers
   `is_new_user: true`.
3. The page asks for their name once and saves it (`PUT /profile` with the new access token), then carries on with
   the authorization request as for any sign-in: consent if the app needs it, then back to your `redirect_uri` with
   the code.

Nothing changes in your app: it still sends people to `/authorize` and exchanges the code.

## Signing out

Sign people out of your app and of the hosted sign-in in one step with OpenID Connect RP-Initiated Logout:

```text
GET /oauth/end-session?id_token_hint=<the ID token>&post_logout_redirect_uri=https://app.example.com/&state=<opaque>
```

- Your back end clears its own session first (and revokes the refresh token at `/oauth/revoke`), then redirects the
  browser here.
- Lullaby revokes the hosted sign-in's browser session (its cookie) and the session the ID token was issued for
  (the token's `sid`): that session's refresh token and access tokens stop working.
- It sends the browser to `post_logout_redirect_uri`, with `state`, only when the URI is one of the client's
  `post_logout_redirect_uris` (exact). The client is the ID token's audience; without a hint, pass `client_id`.
  Otherwise, or with no URI, it shows a "Signed out" page.
- The hint's expiry is not checked (it may be old by the time someone signs out); a hint that does not verify is
  ignored and then no redirect happens.

Discovery lists the endpoint as `end_session_endpoint`.

## Security Best Practices

1. **Always use PKCE** - Even for confidential clients
2. **Validate state** - Prevent CSRF attacks
3. **Use httpOnly cookies** - For server-rendered apps
4. **Short access token TTL** - 15 minutes recommended
5. **Refresh silently** - Before token expires
