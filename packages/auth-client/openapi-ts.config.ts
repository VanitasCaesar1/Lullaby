import { readFileSync } from 'node:fs';

import { defineConfig } from '@hey-api/openapi-ts';

// The document says `format: int64` on every u64/i64 the server sends (timestamps, counts, all far
// below 2^53). The Zod plugin turns that format into `z.coerce.bigint()` while the TypeScript
// type says `number`, so a parsed `expires_in` would be a bigint the type calls a number, and
// JSON.stringify of it throws. JSON numbers are JS numbers here: drop the format, keep `type:
// integer` and the bounds.
function withoutInt64Formats(node: unknown): unknown {
  if (Array.isArray(node)) return node.map(withoutInt64Formats);
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(node)) {
      if (key === 'format' && (value === 'int64' || value === 'uint64')) continue;
      out[key] = withoutInt64Formats(value);
    }
    return out;
  }
  return node;
}

const document = withoutInt64Formats(JSON.parse(readFileSync('./openapi.json', 'utf8')));

export default defineConfig({
  input: document as Record<string, unknown>,
  output: { path: './src/generated', clean: true },
  plugins: [
    '@hey-api/client-fetch',
    '@hey-api/typescript',
    // Responses are not validated by the SDK calls themselves: a document that is a little behind
    // the server would break every app. The Zod schemas are exported for callers that validate.
    { name: '@hey-api/sdk', validator: false },
    'zod',
  ],
});
