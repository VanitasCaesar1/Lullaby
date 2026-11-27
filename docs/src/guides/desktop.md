# Desktop App Integration

Sign people in to desktop applications (Electron, Tauri, native) with Lullaby.

## Overview

Desktop apps use OAuth 2.0 with PKCE and either:
- Custom URL schemes (`com.example.yourapp:/callback`)
- Localhost redirect (`http://localhost:PORT/callback`)

When the redirect is a custom scheme and the browser is on a computer, the hosted sign-in ends on
`/signed-in`: it says the sign-in worked, opens the app once, and offers an "Open &lt;app&gt;" button (a
real click, which browsers allow without asking again). The link with the code stays in the page's
memory only. Phones and tablets get the direct redirect, which their in-app browser sessions catch.

## Electron

```javascript
const { app, BrowserWindow, shell } = require('electron');
const http = require('http');
const crypto = require('crypto');

let authWindow;
let callbackServer;

function generatePKCE() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256')
    .update(verifier).digest('base64url');
  return { verifier, challenge };
}

async function login() {
  const { verifier, challenge } = generatePKCE();
  
  // Start local server for callback
  const port = await startCallbackServer(verifier);
  
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: 'your-desktop-app',
    redirect_uri: `http://localhost:${port}/callback`,
    scope: 'openid profile email',
    code_challenge: challenge,
    code_challenge_method: 'S256'
  });
  
  // Open in system browser
  shell.openExternal(
    `https://auth.example.com/authorize?${params}`
  );
}


function startCallbackServer(verifier) {
  return new Promise((resolve) => {
    callbackServer = http.createServer(async (req, res) => {
      const url = new URL(req.url, 'http://localhost');
      
      if (url.pathname === '/callback') {
        const code = url.searchParams.get('code');
        
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<h1>Login successful!</h1><p>You can close this window.</p>');
        
        // Exchange code for tokens
        const tokens = await exchangeCode(code, verifier);
        
        // Store tokens
        store.set('tokens', tokens);
        
        callbackServer.close();
      }
    });
    
    callbackServer.listen(0, () => {
      resolve(callbackServer.address().port);
    });
  });
}

async function exchangeCode(code, verifier) {
  const response = await fetch('https://auth.example.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: `http://localhost:${callbackServer.address().port}/callback`,
      client_id: 'your-desktop-app',
      code_verifier: verifier
    })
  });
  return response.json();
}
```

## Tauri (Rust)

```rust
use oauth2::{AuthorizationCode, CsrfToken, PkceCodeChallenge, PkceCodeVerifier};
use tauri::Manager;

#[tauri::command]
async fn login(app: tauri::AppHandle) -> Result<(), String> {
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    
    // Store verifier
    app.state::<AuthState>().set_verifier(pkce_verifier);
    
    let auth_url = format!(
        "https://auth.example.com/authorize?\
         response_type=code&\
         client_id=your-tauri-app&\
         redirect_uri=com.example.yourapp:/callback&\
         scope=openid%20profile%20email&\
         code_challenge={}&\
         code_challenge_method=S256",
        pkce_challenge.as_str()
    );
    
    // Open in default browser
    open::that(auth_url).map_err(|e| e.to_string())?;
    
    Ok(())
}
```

## Custom URL Scheme

Register your app to handle `com.example.yourapp:` URLs.

### Windows (registry)
```
HKEY_CLASSES_ROOT\com.example.yourapp
  (Default) = "URL:YourApp Protocol"
  URL Protocol = ""
  shell\open\command
    (Default) = "C:\path\to\yourapp.exe" "%1"
```

### macOS (Info.plist)
```xml
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLSchemes</key>
    <array><string>com.example.yourapp</string></array>
  </dict>
</array>
```

### Linux (.desktop file)
```ini
[Desktop Entry]
MimeType=x-scheme-handler/com.example.yourapp;
```

## Security

- Use PKCE (required)
- Store tokens in OS keychain
- Clear tokens on logout
