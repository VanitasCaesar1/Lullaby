// Empties dist before tsup runs: the two tsup configs build side by side and must not clean each other's output.
import { rmSync } from 'node:fs';

rmSync(new URL('../dist', import.meta.url), { recursive: true, force: true });
