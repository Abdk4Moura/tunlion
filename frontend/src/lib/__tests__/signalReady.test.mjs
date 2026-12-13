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
  const { signalLatch, signalGate, claimOnce, waitForSignal, pairTimeoutReason } = mod
  const sigOf = (sent) => ({ pairClaimV2: (np) => sent.push(np) })
  let current = null
  const opts = (attempt, sent, extra = {}) => ({ isCurrent: () => current === attempt, send: (s) => s.pairClaimV2(attempt.nameplate), ...extra })

  // A claim made before the channel exists waits, then is sent once.
  {
    const gate = signalGate(); const sent = []; let queued = 0
    const a = { nameplate: '3141', claim: true }; current = a
    const p = claimOnce(gate, a, opts(a, sent, { onQueued: () => { queued += 1 } }))
    await tick()
    check('nothing is sent before the channel is ready, and it says queued', sent.length === 0 && queued === 1 && !a.sent)
    check('the welcome opens the gate once', gate.opened(sigOf(sent)) === true && gate.opened(sigOf(sent)) === false)
    check('the claim is sent when it opens, exactly once', (await p) === 'sent' && sent.join() === '3141' && a.sent === true)
    check('the queued-timeout reason is a normal timeout once sent', pairTimeoutReason(a) === 'timeout')
  }
  // Ready already: sent at once, not queued.
  {
    const gate = signalGate(); const sent = []; let queued = 0
    gate.opened(sigOf(sent))
    const a = { nameplate: '2718', claim: true }; current = a
    check('a claim after ready is sent once, never queued', (await claimOnce(gate, a, opts(a, sent, { onQueued: () => { queued += 1 } }))) === 'sent' && sent.join() === '2718' && queued === 0)
  }
  // A disconnect between acquiring the ready signal and sending must not
  // enqueue a Socket.IO packet that can be flushed before the next join.
  {
    const gate = signalGate(); const sent = []; const sig = sigOf(sent)
    gate.opened(sig)
    const a = { nameplate: '1111', claim: true }; current = a
    const p = claimOnce(gate, a, opts(a, sent))
    gate.closed?.(sig)
    await tick()
    check('a second socket starts with no joined room and sends no claim', sent.length === 0 && !gate.ready)
    gate.opened(sig)
    check('the next welcome releases the pending claim once', (await p) === 'sent' && sent.join() === '1111')
  }
  // A queued attempt that was replaced or timed out sends nothing.
  {
    const gate = signalGate(); const sent = []
    const a = { nameplate: '1111', claim: true }; const b = { nameplate: '2222', claim: true }
    current = a
    const pa = claimOnce(gate, a, opts(a, sent))
    current = b
    const pb = claimOnce(gate, b, opts(b, sent))
    check('an unsent queued claim times out as "unreached" (the code is unused)', pairTimeoutReason(a) === 'unreached')
    gate.opened(sigOf(sent))
    check('a superseded attempt is stale', (await pa) === 'stale')
    check('only the current attempt is sent, once', (await pb) === 'sent' && sent.join() === '2222')
  }
  // A failed setup is reported; a retry re-runs it with a fresh latch and is claimed once.
  {
    const gate = signalGate(); const sent = []; let setups = 0
    gate.setSetup(() => { setups += 1 })
    const a = { nameplate: '4040', claim: true }; current = a
    const pa = claimOnce(gate, a, opts(a, sent))
    gate.setupFailed(new Error('config fetch failed'))
    check('a failed setup reports the waiting claim as unreached', (await pa) === 'unreached' && sent.length === 0 && setups === 0)
    check('a welcome after a failure does not open the failed latch', gate.opened(sigOf(sent)) === false && !gate.ready)
    const b = { nameplate: '4040', claim: true }; current = b
    const pb = claimOnce(gate, b, opts(b, sent))
    check('the retry re-runs the setup exactly once', setups === 1 && !gate.failed)
    const c = { nameplate: '4040', claim: true }; current = c
    const pc = claimOnce(gate, c, opts(c, sent))
    check('a second click while it runs does not run it again', setups === 1)
    gate.opened(sigOf(sent))
    check('after the retry the code is claimed exactly once', (await pb) === 'stale' && (await pc) === 'sent' && sent.join() === '4040')
  }
  // With no setup to re-run (a channel already built), a failure stays failed.
  {
    const gate = signalGate()
    gate.setupFailed(new Error('x'))
    const a = { nameplate: '5555', claim: true }; current = a
    check('no re-runnable setup: the claim is final (reload), not a retry', (await claimOnce(gate, a, opts(a, []))) === 'final' && !gate.retryable)
  }
  // A send that throws is told apart from an unreachable server.
  {
    const gate = signalGate(); gate.opened({})
    const a = { nameplate: '6666', claim: true }; current = a
    check('a throwing send is send-failed, not unreached', (await claimOnce(gate, a, opts(a, []))) === 'send-failed' && !!a.sendError && !a.sent)
  }
  // Cleanup: a ready or failed latch is replaced; a pending one keeps its waiter.
  {
    const ready = signalGate(); ready.opened({ id: 1 }); ready.reset()
    check('reset replaces a ready latch (a remount never gets the closed channel)', !ready.ready)
    const failed = signalGate(); failed.setupFailed(new Error('x')); failed.reset()
    check('reset replaces a failed latch (StrictMode: the next mount can open it)', !failed.failed && failed.opened({ id: 2 }) === true)
    const pending = signalGate(); const sent = []
    const a = { nameplate: '7777', claim: true }; current = a
    const pa = claimOnce(pending, a, opts(a, sent))
    pending.reset(); pending.opened(sigOf(sent))
    check('a claim queued across a remount is sent by the new channel', (await pa) === 'sent' && sent.join() === '7777')
  }
  // waitForSignal: the channel, or null at the budget or on failure, timer cleared.
  {
    const g1 = signalGate(); const w1 = waitForSignal(g1, 1000); g1.opened({ id: 'x' })
    check('waitForSignal resolves with the channel', (await w1)?.id === 'x')
    const g2 = signalGate()
    check('waitForSignal gives null at its budget', (await waitForSignal(g2, 20)) === null)
    const g3 = signalGate(); const w3 = waitForSignal(g3, 1000); g3.setupFailed(new Error('x'))
    check('waitForSignal gives null on a failed setup', (await w3) === null)
  }
  // An action with a budget tells a final failure from a retryable one.
  {
    const final = signalGate(); final.setupFailed(new Error('x'))
    check('no channel after a final failure: waitForSignal null, reason final', (await waitForSignal(final, 50)) === null && mod.signalUnavailable(final) === 'final')
    const retry = signalGate(); retry.setSetup(() => {}); retry.setupFailed(new Error('x'))
    check('a retryable failure is unreached, not final', mod.signalUnavailable(retry) === 'unreached')
    const slow = signalGate()
    check('a timeout is unreached, not final', (await waitForSignal(slow, 20)) === null && mod.signalUnavailable(slow) === 'unreached')
  }
  // Early create clicks share one create only for the same code.
  {
    const { createKey, shareEarlyCreate } = mod
    const plain = { key: createKey({ type: 'click' }), p: 1 }
    check('a plain create (a click event) keys as null', plain.key === null && createKey(undefined) === null)
    check('a second plain early click shares the create', shareEarlyCreate(plain, null, { type: 'click' }) === true)
    check('a chosen code does not share a plain create', shareEarlyCreate(plain, null, 'brave-otter') === false)
    const chosen = { key: createKey(' Brave-Otter '), p: 2 }
    check('the same chosen code, cased or spaced differently, shares', shareEarlyCreate(chosen, null, 'brave-otter') === true)
    check('a different chosen code does not share', shareEarlyCreate(chosen, null, 'calm-heron') === false)
    check('nothing is shared once the channel is ready', shareEarlyCreate(chosen, {}, 'brave-otter') === false)
    check('nothing to share without an early create', shareEarlyCreate(null, null, null) === false)
  }

  // The latch itself.
  {
    const latch = signalLatch(); latch.open({ a: 1 }); latch.open({ a: 2 })
    check('a latch keeps its first channel', latch.ready.a === 1)
  }
}

// ---- The code box's text for these outcomes (ui/codeFeedback.js).
{
  let fb = null
  try { fb = (await import('../../ui/codeFeedback.js')).codeFeedback } catch (e) { check(`codeFeedback.js loads (${e.code || e.message})`, false) }
  if (fb) {
    const broken = fb("this page couldn't set up its connection, so the code was not used. Reload the page and enter it again.")
    check('a reload message reads as a sentence with a reload button', broken.tone === 'bad' && broken.reload === true && broken.action === 'Reload the page' && /^This page couldn't set up its connection/.test(broken.text) && /\.$/.test(broken.text))
    const sendFail = fb("this page couldn't send the code, so it was not used. Reload the page and enter it again.")
    check('a send failure also offers the reload', sendFail.reload === true && !sendFail.resubmit)
    const unreached = fb("couldn't reach the tunlion server, so the code was not used. Check your connection and enter it again")
    check('an unreachable server offers Try again (resubmit), not reload', unreached.resubmit === true && !unreached.reload)
    check('the connecting states wait', fb('connecting').tone === 'wait' && fb('connecting-server').tone === 'wait')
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
  // The hook's wiring of the gate (textual, as the hook needs React to run).
  check('the welcome opens the gate', /gateRef\.current\.opened\(sig\)/.test(src))
  check('a setup failure is ignored for a cleaned-up mount, then fails the gate', /if \(cancelled\) return[^\n]*\n[\s\S]{0,600}gateRef\.current\.setupFailed\(e\)/.test(src))
  check('the setup is re-runnable through the gate', /gateRef\.current\.setSetup\(runSetup\)/.test(src))
  check('the run counts as built exactly when it stores its channel, after a cancelled check',
    /const sig = await createSignaling\(cfg\)\n\s*if \(cancelled\) \{[^\n]*return \}[^\n]*\n\s*sigRef\.current = sig\n\s*run\.built = true/.test(src) && (src.match(/run\.built = true/g) || []).length === 1)
  check('create and room switch say reload after a final failure', (src.match(/setPairStatus\(unavailableText\(\)\)/g) || []).length === 2
    && /signalUnavailable\(gateRef\.current\) === 'final' \? SETUP_BROKEN_ACTION : NOT_RESPONDING/.test(src))
  check('early creates are shared by key', /shareEarlyCreate\(early, gateRef\.current\.ready, keyword\)/.test(src) && /key: createKey\(keyword\)/.test(src))
  check('a failure after the run built its channel is final, judged per run', /if \(run\.built\) gateRef\.current\.setSetup\(null\)/.test(src) && /run\.built = true/.test(src))
  check('a final failure says to reload', /outcome === 'final'\) failPairing\(SETUP_BROKEN/.test(src))
  check('cleanup resets the gate', /gateRef\.current\.reset\(\)/.test(src))
  check('the pair timeout uses the queued reason', /pairTimeoutReason\(pendingPakeRef\.current\)/.test(src))
  check('create and room switch wait within a budget', (src.match(/waitForSignal\(gateRef\.current, SIGNAL_WAIT_MS\)/g) || []).length === 2)
}

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('PASS')
