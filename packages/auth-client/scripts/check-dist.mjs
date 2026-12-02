// Proves the built package: all four entries exist in ESM, CJS and types, `AuthApiError` is one class across the
// core, web and native entries in both module formats, only the ui entry carries "use client", the native entry
// imports no React Native module, and the exports of each entry are the ones in contracts/auth-client.txt
// (docs/designs/flows-and-contracts.md §4: `UPDATE_CONTRACTS=1 npm run build` writes the list).
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { checkSurface } from '../../../contracts/lifecycle.mjs';

const root = new URL('../dist/', import.meta.url);
const require = createRequire(import.meta.url);
const entries = ['index', 'web/index', 'ui/index', 'native/index'];

for (const entry of entries) {
  for (const ext of ['js', 'cjs', 'd.ts', 'd.cts']) {
    if (!existsSync(new URL(`${entry}.${ext}`, root))) throw new Error(`dist/${entry}.${ext} is missing`);
  }
}

const head = (entry) => readFileSync(new URL(`${entry}.js`, root), 'utf8').slice(0, 40);
if (!head('ui/index').includes('use client')) throw new Error('dist/ui/index.js has no "use client"');
for (const entry of ['index', 'web/index', 'native/index']) {
  if (head(entry).includes('use client')) throw new Error(`dist/${entry}.js must not say "use client"`);
}

async function sameClass(load) {
  const core = await load('index');
  const web = await load('web/index');
  const native = await load('native/index');
  const out = await web.ask(async () => ({ error: { error: 'x' }, response: new Response(null, { status: 400 }) }));
  if (out.ok || !(out.error instanceof core.AuthApiError)) throw new Error('AuthApiError is not one class across entries');
  // Signed out, so no request is made: the native adapter says so with the core's error class.
  const auth = native.createNativeAuth({ baseUrl: 'https://auth.invalid', store: native.createMemoryTokenStore() });
  const refused = await auth.refresh().catch((error) => error);
  if (!(refused instanceof core.AuthApiError)) throw new Error('the native entry does not share AuthApiError with the core entry');
  for (const name of ['createNativeAuth', 'createSecureTokenStore', 'createNativePasskeys', 'createHostedFlow', 'withStepUp']) {
    if (typeof native[name] !== 'function') throw new Error(`native entry does not export ${name}`);
  }
}
await sameClass((entry) => import(new URL(`${entry}.js`, root).href));
await sameClass(async (entry) => require(new URL(`${entry}.cjs`, root).pathname));

// The adapter takes expo-secure-store, react-native-passkeys, expo-crypto and expo-web-browser from the app: no built
// file (entries and their shared chunks) may import a React Native or Expo module.
for (const file of readdirSync(root, { recursive: true, encoding: 'utf8' })) {
  if (!/\.c?js$/.test(file)) continue;
  const text = readFileSync(new URL(file, root), 'utf8');
  if (/(?:from|require\()\s*['"](?:expo|react-native)/.test(text)) throw new Error(`dist/${file} imports a React Native module`);
}
// The public surface: every export of each entry point, read from its built declaration file with the TypeScript
// compiler (so re-exports from shared chunks and `x as y` renames resolve to the names an app imports), as
// `<entry>:<name>` with `value` (exists at runtime) or `type` (types only).
function exportsOf(entry) {
  const file = fileURLToPath(new URL(`${entry}.d.ts`, root));
  const program = ts.createProgram([file], {
    noEmit: true,
    skipLibCheck: true,
    target: ts.ScriptTarget.ES2020,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    jsx: ts.JsxEmit.ReactJSX,
  });
  const checker = program.getTypeChecker();
  const source = program.getSourceFile(file);
  const module = source && checker.getSymbolAtLocation(source);
  if (!module) throw new Error(`dist/${entry}.d.ts has no exports`);
  return checker.getExportsOfModule(module).map((symbol) => {
    const target = symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
    return [symbol.getName(), target.flags & ts.SymbolFlags.Value ? 'value' : 'type'];
  });
}

const surface = new Map();
for (const entry of entries) {
  const names = exportsOf(entry);
  const runtime = Object.keys(await import(new URL(`${entry}.js`, root).href));
  const values = new Set(names.filter(([, kind]) => kind === 'value').map(([name]) => name));
  const unlisted = runtime.filter((name) => name !== 'default' && !values.has(name));
  if (unlisted.length) throw new Error(`dist/${entry}.js exports ${unlisted.join(', ')}, which dist/${entry}.d.ts does not declare`);
  const label = entry.replace(/\/index$/, '');
  for (const [name, kind] of names) surface.set(`${label}:${name}`, kind);
}
checkSurface({
  surface: 'auth-client',
  header:
    'The exports of @lullaby/auth-client per entry point (index, web, ui, native): value, or type for a type only.\nRead from the built declaration files by packages/auth-client/scripts/check-dist.mjs.',
  code: surface,
});

console.log(
  `dist ok: index, web, ui, native in ESM, CJS and types; one AuthApiError; "use client" on ui only; native imports no RN module; ${surface.size} exports match contracts/auth-client.txt`,
);
