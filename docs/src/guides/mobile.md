# Mobile App Integration

Sign people in to iOS and Android apps with Lullaby.

## Overview

Mobile apps use OAuth 2.0 with PKCE and a private-use URL scheme named after a domain you own, reversed (`com.example.yourapp:/callback`; a bare `yourapp://` is refused at registration), or an https app link, for callbacks.

## iOS (Swift)

### Setup

Add URL scheme to `Info.plist`:

```xml
<key>CFBundleURLTypes</key>
<array>
    <dict>
        <key>CFBundleURLSchemes</key>
        <array>
            <string>com.example.yourapp</string>
        </array>
    </dict>
</array>
```

### Implementation

```swift
import AuthenticationServices

class AuthManager: NSObject, ASWebAuthenticationPresentationContextProviding {
    
    private var codeVerifier: String?
    
    func login() {
        // Generate PKCE
        codeVerifier = generateCodeVerifier()
        let codeChallenge = generateCodeChallenge(codeVerifier!)
        
        // Build URL
        var components = URLComponents(string: "https://auth.example.com/authorize")!
        components.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: "your-app-ios"),
            URLQueryItem(name: "redirect_uri", value: "com.example.yourapp:/callback"),
            URLQueryItem(name: "scope", value: "openid profile email"),
            URLQueryItem(name: "code_challenge", value: codeChallenge),
            URLQueryItem(name: "code_challenge_method", value: "S256")
        ]
        
        // Start auth session
        let session = ASWebAuthenticationSession(
            url: components.url!,
            callbackURLScheme: "com.example.yourapp"
        ) { callbackURL, error in
            guard let url = callbackURL else { return }
            self.handleCallback(url)
        }
        
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = true
        session.start()
    }
    
    func handleCallback(_ url: URL) {
        guard let code = URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?.first(where: { $0.name == "code" })?.value else { return }
        
        exchangeCode(code)
    }
    
    func exchangeCode(_ code: String) {
        var request = URLRequest(url: URL(string: "https://auth.example.com/token")!)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        
        let body = [
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "com.example.yourapp:/callback",
            "client_id": "your-app-ios",
            "code_verifier": codeVerifier!
        ].map { "\($0.key)=\($0.value)" }.joined(separator: "&")
        
        request.httpBody = body.data(using: .utf8)
        
        URLSession.shared.dataTask(with: request) { data, _, _ in
            guard let data = data,
                  let tokens = try? JSONDecoder().decode(TokenResponse.self, from: data) else { return }
            
            // Store tokens in Keychain
            KeychainHelper.save(tokens.accessToken, for: "access_token")
            KeychainHelper.save(tokens.refreshToken, for: "refresh_token")
        }.resume()
    }
    
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.windows.first!
    }
}
```

## Android (Kotlin)

### Setup

Add to `AndroidManifest.xml`:

```xml
<activity android:name=".AuthCallbackActivity"
    android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="com.example.yourapp" android:path="/callback" />
    </intent-filter>
</activity>
```

### Implementation

```kotlin
class AuthManager(private val context: Context) {
    
    private var codeVerifier: String? = null
    
    fun login() {
        codeVerifier = generateCodeVerifier()
        val codeChallenge = generateCodeChallenge(codeVerifier!!)
        
        val uri = Uri.parse("https://auth.example.com/authorize").buildUpon()
            .appendQueryParameter("response_type", "code")
            .appendQueryParameter("client_id", "your-app-android")
            .appendQueryParameter("redirect_uri", "com.example.yourapp:/callback")
            .appendQueryParameter("scope", "openid profile email")
            .appendQueryParameter("code_challenge", codeChallenge)
            .appendQueryParameter("code_challenge_method", "S256")
            .build()
        
        // Use Custom Tabs for better UX
        CustomTabsIntent.Builder()
            .build()
            .launchUrl(context, uri)
    }
    
    suspend fun handleCallback(uri: Uri) {
        val code = uri.getQueryParameter("code") ?: return
        exchangeCode(code)
    }
    
    private suspend fun exchangeCode(code: String) {
        val client = OkHttpClient()
        
        val body = FormBody.Builder()
            .add("grant_type", "authorization_code")
            .add("code", code)
            .add("redirect_uri", "com.example.yourapp:/callback")
            .add("client_id", "your-app-android")
            .add("code_verifier", codeVerifier!!)
            .build()
        
        val request = Request.Builder()
            .url("https://auth.example.com/token")
            .post(body)
            .build()
        
        withContext(Dispatchers.IO) {
            val response = client.newCall(request).execute()
            val tokens = Json.decodeFromString<TokenResponse>(response.body!!.string())
            
            // Store tokens securely
            EncryptedSharedPreferences.create(context, "auth_prefs", ...)
                .edit()
                .putString("access_token", tokens.accessToken)
                .putString("refresh_token", tokens.refreshToken)
                .apply()
        }
    }
}
```

## React Native

```javascript
import { authorize, refresh } from 'react-native-app-auth';

const config = {
  issuer: 'https://auth.example.com',
  clientId: 'your-app-mobile',
  redirectUrl: 'com.example.yourapp:/callback',
  scopes: ['openid', 'profile', 'email'],
  usePKCE: true,
};

async function login() {
  try {
    const result = await authorize(config);
    
    // Store tokens
    await SecureStore.setItemAsync('access_token', result.accessToken);
    await SecureStore.setItemAsync('refresh_token', result.refreshToken);
    
    return result;
  } catch (error) {
    console.error('Auth error:', error);
  }
}

async function refreshTokens() {
  const refreshToken = await SecureStore.getItemAsync('refresh_token');
  
  const result = await refresh(config, { refreshToken });
  
  await SecureStore.setItemAsync('access_token', result.accessToken);
  if (result.refreshToken) {
    await SecureStore.setItemAsync('refresh_token', result.refreshToken);
  }
  
  return result;
}
```

## Flutter

```dart
import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class AuthService {
  final FlutterAppAuth _appAuth = FlutterAppAuth();
  final FlutterSecureStorage _storage = FlutterSecureStorage();
  
  Future<void> login() async {
    final result = await _appAuth.authorizeAndExchangeCode(
      AuthorizationTokenRequest(
        'your-app-flutter',
        'com.example.yourapp:/callback',
        issuer: 'https://auth.example.com',
        scopes: ['openid', 'profile', 'email'],
      ),
    );
    
    await _storage.write(key: 'access_token', value: result?.accessToken);
    await _storage.write(key: 'refresh_token', value: result?.refreshToken);
  }
  
  Future<String?> refreshTokens() async {
    final refreshToken = await _storage.read(key: 'refresh_token');
    
    final result = await _appAuth.token(
      TokenRequest(
        'your-app-flutter',
        'com.example.yourapp:/callback',
        issuer: 'https://auth.example.com',
        refreshToken: refreshToken,
      ),
    );
    
    await _storage.write(key: 'access_token', value: result?.accessToken);
    return result?.accessToken;
  }
}
```

## Your own sign-in screens (email code, Google, Apple)

An app that draws its own screens calls Lullaby's sign-in endpoints directly with its public native client id:

```http
POST /email/otp/send     {"email": "a@example.com", "client_id": "my-app"}
POST /email/otp/verify   {"email": "a@example.com", "code": "123456", "client_id": "my-app", "name": "Asha"}
POST /social/token       {"provider": "google", "id_token": "<from Google Sign-In>", "client_id": "my-app"}
```

The verify and social answers are `{"user_id", "access_token", "refresh_token", "token_type", "expires_in",
"is_new_user", "session_id"}`. With `passwordless_sign_up` on the client, an unknown address gets a code too and the
verify creates the account (`is_new_user: true`, `name` set); see
[OAuth clients](../advanced/custom-clients.md#passwordless-sign-up). Google and Apple ID tokens must be issued to a
client id Lullaby knows (`GOOGLE_IOS_CLIENT_ID`, `GOOGLE_ANDROID_CLIENT_ID`, `APPLE_BUNDLE_ID`, each a
comma-separated list for apps that ship several builds).

**A second factor.** When the account owes one, the answer is instead `{"requires_mfa": true, "mfa_token": "...",
"mfa_methods": ["totp", "backup", "passkey"]}`. Answer it with:

```http
POST /login/mfa   {"mfa_token": "...", "code": "123456", "method": "totp", "client_id": "my-app"}
```

(`method` is `totp` or `backup`; a passkey uses `POST /login/mfa/passkey/start` with the `mfa_token`, then
`/login/mfa/passkey/finish`). The answer has `access_token`, `refresh_token`, `token_type`, `expires_in` and
`session_id`. With `enrollment_required: true` the token only allows enrolling a factor first.

**Refreshing.** Refresh at the token endpoint with only the client id (a public client has no secret):

```http
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&client_id=my-app&refresh_token=<token>
```

A native client rotates refresh tokens: each refresh returns a new one and the old one is spent; presenting a spent
one again ends the session. So refresh **single-flight**: one refresh at a time in the whole app, every caller
waiting on it, and the new pair stored before anything else uses it. Sign out with
`POST /token/revoke` (`token=<refresh token>&token_type_hint=refresh_token&client_id=my-app`).

**Testing.** On a development deployment, [test mode](../advanced/test-mode.md) gives addresses you choose a fixed
code and sends no email, for automated tests and app review accounts.

## Security Best Practices

1. **Always use PKCE** - Required for mobile apps
2. **Use system browser** - ASWebAuthenticationSession / Custom Tabs
3. **Store tokens securely** - Keychain (iOS) / EncryptedSharedPreferences (Android)
4. **Refresh proactively** - Before token expires
5. **Handle token revocation** - Clear tokens on logout
