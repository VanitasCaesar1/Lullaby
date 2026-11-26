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
    include: ['src/lib/**/*.test.ts', 'src/**/*.test.tsx'],
    environment: 'node',
  },
})
