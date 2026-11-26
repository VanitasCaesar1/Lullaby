import { readFileSync } from 'node:fs';

import { expect, test } from 'vitest';

import { CLIENT_VERSION } from '../src/version';

test('the version sent in X-Lullaby-Client is the package version', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  expect(CLIENT_VERSION).toBe(pkg.version);
});
