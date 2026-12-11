// node frontend/src/ui/__tests__/codeFeedback.test.mjs
// A partner that leaves mid-ceremony never said the code was wrong. Its
// outcome is typed, and the words must not blame the person's input.
import assert from 'node:assert/strict'
import { codeFeedback } from '../codeFeedback.js'

const left = codeFeedback({ kind: 'peer-left' })
assert.equal(left.tone, 'bad')
assert.match(left.text, /other device.*no longer available/i)
assert.doesNotMatch(left.text, /mistyped|already used|expired|didn't work/i)
assert.equal(left.action, 'Enter another code')

const unknown = codeFeedback({ kind: 'something-unrecognised' })
assert.doesNotMatch(unknown.text, /\[object Object\]/, 'structured statuses never render as objects')
assert.doesNotMatch(unknown.text, /mistyped|already used|expired/i)
console.log('codeFeedback: all checks pass')
