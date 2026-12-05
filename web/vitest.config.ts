import { defineConfig } from 'vitest/config'
import { resolve } from 'path'

// Unit tests of `src/lib` (pure modules, no DOM) and component tests (`*.test.tsx`, each file picks jsdom with a
// `@vitest-environment` docblock). Kept apart from vite.config.ts so the build's plugins and dev
// proxy stay out of the test run.
export default defineConfig({
  resolve: {
    alias: { '@': resolve(__dirname, 'src') },
  },
  test: {
    // `src/styles` holds the token contrast test; `scripts/` the design check's rule tests.
    // `e2e/` is the Playwright suite (`npm run e2e`); vitest never picks it up. `src/flows` holds the flow definitions'
    // rule tests (a step's outcome leads to the next step), which need no browser.
    include: ['src/lib/**/*.test.ts', 'src/flows/**/*.test.ts', 'src/styles/**/*.test.ts', 'src/**/*.test.tsx', 'scripts/**/*.test.mjs'],
    exclude: ['e2e/**', 'node_modules/**'],
    environment: 'node',
    // The image build runs these beside the Rust build on one machine: a page test can take far longer than on an idle
    // laptop, so a slow run is not a failure.
    testTimeout: 30000,
    hookTimeout: 30000,
  },
})
