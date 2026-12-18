// node frontend/src/lib/__tests__/pairWords.test.mjs
import fs from 'node:fs'
import { pairFailureKey, pairErrorSentenceIn } from '../pairWords.js'

const table = JSON.parse(fs.readFileSync(new URL('../pairWords.json', import.meta.url), 'utf8'))
let ok = true
for (const [error, why, want] of table.cases) {
  const got = pairFailureKey(error, why)
  if (got !== want) { console.log(`  !! ${JSON.stringify([error, why])}: got ${got} want ${want}`); ok = false }
  if (!table.words[got]) { console.log(`  !! no sentence for ${got}`); ok = false }
}
if (pairErrorSentenceIn(table.words, 'invalid', 'unknown') !== table.words.unknown) { console.log('  !! lookup'); ok = false }
console.log(`  ${table.cases.length} cases against the Rust classifier`)
if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('PAIR WORDS TESTS PASS')
