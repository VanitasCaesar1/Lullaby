#!/usr/bin/env node
// Builds contracts/tokens.txt from the token table of gen-tokens.mjs (one line per public `--lx-*` token, the names in
// `aliases` marked `alias`) and compares it with the committed file, by the rules of docs/designs/flows-and-contracts.md
// §4.2 and §4.3 (contracts/lifecycle.mjs):
//
//   node scripts/export-contracts.mjs                      fail when the table and the file disagree
//   UPDATE_CONTRACTS=1 node scripts/export-contracts.mjs   write the file (a reviewed diff)
//
// `npm run check:contracts` runs it; it is in the CI web job and the Docker web stage.
import { checkSurface } from '../../contracts/lifecycle.mjs'
import { publicTokens } from './gen-tokens.mjs'

try {
  const result = checkSurface({
    surface: 'tokens',
    header:
      'The public CSS tokens: every --lx-* token, and today\'s names kept as aliases (attribute alias).\nExported from web/scripts/gen-tokens.mjs.',
    code: publicTokens(),
  })
  console.log(`contracts/tokens.txt ${result}`)
} catch (e) {
  console.error(e.message)
  process.exit(1)
}
