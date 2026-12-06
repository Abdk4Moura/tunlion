// node frontend/src/lib/__tests__/signalReady.test.mjs
// A code typed before the page's signalling channel exists must be claimed
// once the channel is ready, exactly once, and never silently dropped.
//
// Part 1 drives the latch and the send rule the hook uses.
// Part 2 is a source guard on useTunlion.js: a send on the signalling ref
// through an optional chain (`sigRef.current?.pairClaimV2(...)`) is a no-op
// while the ref is still empty, which is how a claim typed during page load
// sent nothing and logged nothing. Only cache and lifecycle calls whose state
// a later channel re-derives may use one.
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

let ok = true
const check = (label, cond) => { console.log(`  ${label}: ${cond ? 'OK' : '!! FAIL'}`); if (!cond) ok = false }
const tick = () => new Promise((r) => setTimeout(r, 0))

const here = path.dirname(fileURLToPath(import.meta.url))
let mod = null
try { mod = await import('../signalReady.js') } catch (e) { check(`signalReady.js loads (${e.code || e.message})`, false) }

if (mod) {
  const { signalLatch, sendWhenReady } = mod
  // A claim made before the channel exists waits, then sends once.
  {
    const latch = signalLatch()
    const sent = []
    const sig = { pairClaimV2: (np) => sent.push(np) }
    let current = 'a'
    const p = sendWhenReady(latch, () => current === 'a', (s) => s.pairClaimV2('3141'))
    await tick()
    check('nothing is sent before the channel is ready', sent.length === 0)
    latch.open(sig)
    check('the claim is sent when it opens', (await p) === true && sent.length === 1 && sent[0] === '3141')
    latch.open(sig)
    await tick()
    check('a second open sends nothing more', sent.length === 1)
  }
  // Ready already: sent at once.
  {
    const latch = signalLatch()
    const sent = []
    latch.open({ pairClaimV2: (np) => sent.push(np) })
    await sendWhenReady(latch, () => true, (s) => s.pairClaimV2('2718'))
    check('a claim after ready is sent once', sent.length === 1 && sent[0] === '2718')
  }
  // A queued attempt that was replaced or timed out sends nothing.
  {
    const latch = signalLatch()
    const sent = []
    let current = 'first'
    const a = sendWhenReady(latch, () => current === 'first', (s) => s.pairClaimV2('1111'))
    current = 'second'
    const b = sendWhenReady(latch, () => current === 'second', (s) => s.pairClaimV2('2222'))
    latch.open({ pairClaimV2: (np) => sent.push(np) })
    check('a superseded attempt reports stale', (await a) === false)
    check('only the current attempt is sent, once', (await b) === true && sent.join() === '2222')
  }
  // A channel that can never come up is reported, not waited on in silence.
  {
    const latch = signalLatch()
    let sent = 0
    const p = sendWhenReady(latch, () => true, () => { sent += 1 })
    latch.fail(new Error('config fetch failed'))
    let err = null
    try { await p } catch (e) { err = e }
    check('a failed channel rejects the waiting claim', err && /config fetch failed/.test(err.message) && sent === 0)
    let late = null
    try { await latch.when() } catch (e) { late = e }
    check('a later waiter is told too', !!late)
    latch.open({})
    check('a failed latch does not open afterwards', latch.ready === null)
  }
}

// ---- Part 2: the source guard.
{
  const src = fs.readFileSync(path.join(here, '..', 'useTunlion.js'), 'utf8')
  // Calls a later channel makes moot: caches it reads at creation (identity,
  // token), teardown of one that exists (suspend, leave), reconnect triggers
  // for a socket that connects on creation anyway, and test-only probes.
  const lifecycle = new Set(['setIdentity', 'setToken', 'suspend', 'leave', 'reconnect', 'resume', 'reviveAfterPageHide', 'dropForTest', 'socket', 'suspended'])
  const sites = []
  src.split('\n').forEach((line, i) => {
    for (const m of line.matchAll(/sigRef\.current\?\.(\w+)/g)) {
      if (!lifecycle.has(m[1])) sites.push(`useTunlion.js:${i + 1} sigRef.current?.${m[1]}`)
    }
    // The same no-op spelled out: an action that returns when there is no channel.
    if (/if \(!sig\)\s*return\b/.test(line)) sites.push(`useTunlion.js:${i + 1} ${line.trim()}`)
  })
  check(`no send on the signalling ref can be a silent no-op (${sites.length} found)`, sites.length === 0)
  for (const s of sites) console.log('    ' + s)
  // The ready path is the one the claims use.
  const claims = src.match(/claimWhenReady\(attempt\)/g) || []
  check('both code claims (pair, receive) go through the ready path', claims.length === 2)
}

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('PASS')
