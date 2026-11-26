# API Response Formats

Standard response formats used across Treato ID API.

## Success Responses

### Single Resource

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "name": "John Doe",
  "created_at": "2024-01-15T10:00:00Z"
}
```

### Collection

```json
{
  "items": [...],
  "total": 150,
  "limit": 50,
  "offset": 0
}
```

### Action Result

```json
{
  "message": "Operation completed successfully"
}
```

## Token Response

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g...",
  "id_token": "eyJhbGciOiJSUzI1NiIs...",
  "scope": "openid profile email"
}
```

## Date/Time Format

All timestamps use ISO 8601 format in UTC:

```
2024-01-15T10:30:00Z
```

## Pagination

Endpoints returning lists support:

| Parameter | Description | Default |
|-----------|-------------|---------|
| `limit` | Items per page | 20 |
| `offset` | Starting position | 0 |

## HTTP Status Codes

| Code | Meaning |
|------|---------|
| 200 | Success |
| 201 | Created |
| 204 | No Content (success, no body) |
| 400 | Bad Request |
| 401 | Unauthorized |
| 403 | Forbidden |
| 404 | Not Found |
| 409 | Conflict |
| 429 | Too Many Requests |
| 500 | Internal Server Error |
