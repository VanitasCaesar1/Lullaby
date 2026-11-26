# Custom OAuth Clients

Register and manage OAuth clients for your applications.

## Client Types

| Type | Description | Use Case |
|------|-------------|----------|
| `confidential` | Can securely store secrets | Server-side apps |
| `public` | Cannot store secrets | SPAs, mobile, desktop |

## Register a Client

```http
POST /clients
Content-Type: application/json

{
  "name": "My Application",
  "redirect_uris": [
    "https://myapp.com/callback",
    "http://localhost:3000/callback"
  ],
  "client_type": "confidential"
}
```

**Response:**
```json
{
  "client_id": "abc123def456",
  "client_secret": "secret_xyz789",
  "name": "My Application",
  "redirect_uris": ["https://myapp.com/callback"],
  "client_type": "confidential",
  "created_at": "2024-01-15T10:00:00Z"
}
```

> ⚠️ Save the `client_secret` - it's only shown once!

## List Clients

```http
GET /clients
```

## Get Client

```http
GET /clients/:client_id
```

## Delete Client

```http
DELETE /clients/:client_id
```

## Client Configuration

### Redirect URIs

- Must be HTTPS in production
- Localhost allowed for development
- Custom schemes for native apps (`yourapp://`)
- Exact match required

### Scopes

Available scopes:
- `openid` - Required for OIDC
- `profile` - Name, avatar
- `email` - Email address
- `offline_access` - Refresh tokens

## Security Recommendations

1. **Use confidential clients** when possible
2. **Rotate secrets** periodically
3. **Limit redirect URIs** to necessary domains
4. **Use PKCE** for all clients
5. **Request minimal scopes**
