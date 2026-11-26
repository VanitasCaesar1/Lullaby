# Mobile App Integration

Integrate Treato IDentication into iOS and Android apps.

## Overview

Mobile apps use OAuth 2.0 with PKCE and custom URL schemes for callbacks.

## iOS (Swift)

### Setup

Add URL scheme to `Info.plist`:

```xml
<key>CFBundleURLTypes</key>
<array>
    <dict>
        <key>CFBundleURLSchemes</key>
        <array>
            <string>yourapp</string>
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
        var components = URLComponents(string: "https://auth.treatoapp.com/authorize")!
        components.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: "your-app-ios"),
            URLQueryItem(name: "redirect_uri", value: "yourapp://callback"),
            URLQueryItem(name: "scope", value: "openid profile email"),
            URLQueryItem(name: "code_challenge", value: codeChallenge),
            URLQueryItem(name: "code_challenge_method", value: "S256")
        ]
        
        // Start auth session
        let session = ASWebAuthenticationSession(
            url: components.url!,
            callbackURLScheme: "yourapp"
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
        var request = URLRequest(url: URL(string: "https://auth.treatoapp.com/token")!)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        
        let body = [
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "yourapp://callback",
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
        <data android:scheme="yourapp" android:host="callback" />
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
        
        val uri = Uri.parse("https://auth.treatoapp.com/authorize").buildUpon()
            .appendQueryParameter("response_type", "code")
            .appendQueryParameter("client_id", "your-app-android")
            .appendQueryParameter("redirect_uri", "yourapp://callback")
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
            .add("redirect_uri", "yourapp://callback")
            .add("client_id", "your-app-android")
            .add("code_verifier", codeVerifier!!)
            .build()
        
        val request = Request.Builder()
            .url("https://auth.treatoapp.com/token")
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
  issuer: 'https://auth.treatoapp.com',
  clientId: 'your-app-mobile',
  redirectUrl: 'yourapp://callback',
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
        'yourapp://callback',
        issuer: 'https://auth.treatoapp.com',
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
        'yourapp://callback',
        issuer: 'https://auth.treatoapp.com',
        refreshToken: refreshToken,
      ),
    );
    
    await _storage.write(key: 'access_token', value: result?.accessToken);
    return result?.accessToken;
  }
}
```

## Security Best Practices

1. **Always use PKCE** - Required for mobile apps
2. **Use system browser** - ASWebAuthenticationSession / Custom Tabs
3. **Store tokens securely** - Keychain (iOS) / EncryptedSharedPreferences (Android)
4. **Refresh proactively** - Before token expires
5. **Handle token revocation** - Clear tokens on logout
