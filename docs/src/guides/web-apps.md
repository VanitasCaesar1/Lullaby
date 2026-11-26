# Web Application Integration

Integrate Treato IDentication into your web application.

## Overview

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   Browser   │────>│  Your App   │────>│   Treato ID    │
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
  
  window.location.href = `https://auth.treatoapp.com/authorize?${params}`;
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
  const response = await fetch('https://auth.treatoapp.com/token', {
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
  
  const response = await fetch('https://auth.treatoapp.com/refresh', {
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
    const res = await fetch('https://auth.treatoapp.com/userinfo', {
      headers: { 'Authorization': `Bearer ${token}` }
    });
    if (res.ok) return res.json();
    return null;
  }

  function login() {
    // Redirect to Treato ID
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
  const issuer = await Issuer.discover('https://auth.treatoapp.com');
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

## Security Best Practices

1. **Always use PKCE** - Even for confidential clients
2. **Validate state** - Prevent CSRF attacks
3. **Use httpOnly cookies** - For server-rendered apps
4. **Short access token TTL** - 15 minutes recommended
5. **Refresh silently** - Before token expires
