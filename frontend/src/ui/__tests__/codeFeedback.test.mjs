// node frontend/src/ui/__tests__/codeFeedback.test.mjs
import fs from 'node:fs'
import { codeFeedback } from '../codeFeedback.js'
import { pairFailureKey, pairErrorSentenceIn } from '../../lib/pairWords.js'

const table = JSON.parse(fs.readFileSync(new URL('../../lib/pairWords.json', import.meta.url), 'utf8'))
let ok = true
const eq = (label, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) { console.log(`  !! ${label}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); ok = false } else console.log(`  ${label}: OK`) }

// Every refusal the table owns shows the table's own sentence, picked by its KEY.
for (const [error, why, key] of table.cases) {
  const failure = pairFailureKey(error, why)
  const text = pairErrorSentenceIn(table.words, error, why)
  const fb = codeFeedback({ failure, text })
  eq(`${key}: the table's sentence, bad tone`, [fb.tone, fb.text], ['bad', table.words[key]])
}
eq('a slow-down offers Try again', codeFeedback({ failure: 'slow-down', text: table.words['slow-down'] }).action, 'Try again')
eq('a used code offers another code', codeFeedback({ failure: 'taken', text: table.words.taken }).action, 'Enter another code')
// The sentence is never read: the same words under a different key keep that key's action.
eq('the key decides, not the words', codeFeedback({ failure: 'bad-nameplate', text: table.words.unknown }).action, 'Try again')
// Statuses that are not refusals are worded as before.
eq('connecting', codeFeedback('connecting').tone, 'wait')
eq('the other status strings still work', codeFeedback('key confirmation failed').text, "That code didn't match. Check the words and try again.")
eq('null is null', codeFeedback(null), null)
if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('CODE FEEDBACK TESTS PASS')
