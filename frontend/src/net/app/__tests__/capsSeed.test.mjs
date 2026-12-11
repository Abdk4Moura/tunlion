// node frontend/src/net/app/__tests__/capsSeed.test.mjs
// When a same-uid link supersedes an older sid, the new row seeds its shell
// capability from the replaced link, which already announced it.
import assert from 'node:assert/strict'
import { shellFromSuperseded } from '../state.js'

const links = new Map([
  ['old-sid', { peerUid: 'uid-1', peerShell: true }],
  ['other', { peerUid: 'uid-2', peerShell: false }],
])
assert.equal(shellFromSuperseded(links, 'uid-1'), true)
assert.equal(shellFromSuperseded(links, 'uid-2'), false)
assert.equal(shellFromSuperseded(links, null), false)
assert.equal(shellFromSuperseded(new Map(), 'uid-1'), false)
console.log('capsSeed: all checks pass')
