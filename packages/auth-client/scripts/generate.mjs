// Generates src/generated from openapi.json (see openapi-ts.config.ts), then points the Zod
// schemas at `zod/v4`: Zod 3.25+ serves Zod 4 under that path and Zod 4 keeps it, so one build
// works for an app on either.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

execFileSync('npx', ['openapi-ts'], { stdio: 'inherit' });

const file = new URL('../src/generated/zod.gen.ts', import.meta.url);
const source = readFileSync(file, 'utf8');
let patched = source.replace("from 'zod';", "from 'zod/v4';");
if (patched === source) throw new Error("zod.gen.ts has no `from 'zod'` import to point at zod/v4");
// A map (`additionalProperties` with no properties) comes out as the Zod 3 form `z.record(value)`
// for any simple value schema, e.g. `z.record(z.unknown())` or `z.record(z.string())`; Zod 4 wants
// the key schema first (generator 0.99.0).
patched = patched.replace(/z\.record\((z\.\w+\(\))\)/g, 'z.record(z.string(), $1)');
writeFileSync(file, patched);
