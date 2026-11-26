import { defineConfig } from 'tsup';

// zod is the caller's: the generated schemas import it and the app's copy must be the one used. react is the app's too.
const external = ['zod', 'zod/v4', 'react', 'react-dom', 'react/jsx-runtime'];

export default defineConfig([
  {
    // The core client, the web (BFF) adapter and the native (Expo) adapter share one build with code splitting, so
    // `AuthApiError` is one class for all three entries, in ESM and in CJS (`scripts/check-dist.mjs` proves it).
    // Server-safe: no "use client". The native entry imports no React Native module (the app passes expo-secure-store,
    // react-native-passkeys and the rest in), so nothing there needs bundling or marking external.
    entry: { index: 'src/index.ts', 'web/index': 'src/web/index.ts', 'native/index': 'src/native/index.ts' },
    format: ['esm', 'cjs'],
    dts: true,
    splitting: true,
    sourcemap: true,
    target: 'es2020',
    external,
  },
  {
    // The React screens. "use client" so a Next.js server component can import them. It bundles its own copy of the
    // browser passkey wrapper; the screens recognise a `PasskeyError` by its name, not by class identity.
    entry: { 'ui/index': 'src/ui/index.ts' },
    format: ['esm', 'cjs'],
    dts: true,
    sourcemap: true,
    target: 'es2020',
    external,
    banner: { js: '"use client";' },
  },
]);
