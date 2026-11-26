# API reference (OpenAPI)

The authoritative reference for the routes apps call is the OpenAPI 3.1 document the server serves:

```bash
curl https://auth.example.com/openapi.json
```

It is built from the `#[utoipa::path]` annotations on the handlers, so it cannot drift from the code silently:

- tests fail when a route under the apps' prefixes is not documented, or a documented path is not a route;
- the same document is committed at `packages/auth-client/openapi.json`, and a test fails when the two differ
  (`UPDATE_OPENAPI=1 cargo test -p lullaby-api openapi` rewrites it);
- `packages/auth-client/openapi.internal.json` documents the routes only machine clients call
  (`/internal/events`, `/internal/api-keys/verify`); no route serves it.

Console (`/admin/*`) routes are not in either document; they are the admin console's API and may change with it.
There is no Swagger UI: load the document into the viewer you prefer. Every operation lists the error shapes its route
can send (see [API response formats](../reference/responses.md) and [Error codes](../reference/errors.md)).

The TypeScript client `@lullaby/auth-client` is generated from the document; see the
[developer guide](../guides/developer-guide.md#typescript-client-and-openapi).

The pages in this section describe the main groups of routes in prose, with examples:

- [Sign-in and sign-up](authentication.md)
- [Phone sign-in](phone.md)
- [OAuth 2.0 endpoints](oauth.md)
- [Profile](profile.md)
- [Two-factor authentication](2fa.md)
- [Sessions and security](security.md)
- [Admin endpoints](admin.md)

Where a prose page and `/openapi.json` disagree, the document is right.
