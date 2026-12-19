// The page's signalling channel exists only once /api/config (and /api/room)
// have answered, the socket is open and its first room join is welcomed. A
// person can act before that: a code typed while the page still loads. Such an
// action waits here for the channel. It never finds "no channel yet" and does
// nothing (an optional call on a missing channel sent no claim, logged no
// error and left the code box on "pairing" until its timeout).

// A one-shot latch: open(sig) once the channel is ready, fail(err) if it can
// never be. when() resolves for every waiter, early or late, exactly once.
export function signalLatch() {
  let value = null
  let error = null
  const waiters = []
  return {
    get ready() { return value },
    get failed() { return error },
    open(sig) {
      if (value || error || !sig) return
      value = sig
      for (const w of waiters.splice(0)) w.resolve(sig)
    },
    fail(err) {
      if (value || error) return
      error = err || new Error('signalling failed')
      for (const w of waiters.splice(0)) w.reject(error)
    },
    when() {
      if (value) return Promise.resolve(value)
      if (error) return Promise.reject(error)
      return new Promise((resolve, reject) => waiters.push({ resolve, reject }))
    },
  }
}

// The hook's view of its channel across mounts and failed setups.
// - opened(sig): the first welcomed join; later welcomes change nothing.
// - setupFailed(err): /api/config or /api/room failed; waiters are told.
// - reset(): a mount's cleanup. A ready or failed latch is replaced (the next
//   mount builds a new channel); a pending one is kept, so a claim queued
//   during a remount (StrictMode, HMR) carries over to the new channel.
// - current(): the latch an action waits on. After a failed setup, an action
//   the person starts (a retry) gets a fresh latch and re-runs the setup once.
export function signalGate() {
  let latch = signalLatch()
  let setup = null
  return {
    get ready() { return latch.ready },
    get failed() { return latch.failed },
    get retryable() { return !!setup },
    setSetup(fn) { setup = fn },
    opened(sig) {
      if (latch.ready || latch.failed) return false
      latch.open(sig)
      return true
    },
    setupFailed(err) { latch.fail(err) },
    reset() {
      if (latch.ready || latch.failed) latch = signalLatch()
      setup = null
    },
    current() {
      if (latch.failed && setup) {
        latch = signalLatch()
        setup()
      }
      return latch
    },
  }
}

// Claim once the channel is ready, if the attempt is still the current one:
// one attempt sends at most once; an attempt replaced or timed out meanwhile
// (a second code, the pair timeout) sends nothing. Resolves to
//   'sent'        the claim went out (attempt.sent is set)
//   'stale'       the attempt was no longer current
//   'unreached'   the channel's setup failed; the code was not used, and a
//                 retry sets it up again
//   'final'       the setup failed after building its channel: no retry can
//                 work on this page (reload)
//   'send-failed' the channel threw on the send itself
export async function claimOnce(gate, attempt, { isCurrent, onQueued, send }) {
  const latch = gate.current()
  if (!latch.ready) onQueued?.()
  let sig
  try { sig = await latch.when() } catch { return gate.retryable ? 'unreached' : 'final' }
  if (!isCurrent()) return 'stale'
  try { send(sig) } catch (e) { attempt.sendError = e; return 'send-failed' }
  attempt.sent = true
  return 'sent'
}

// The channel, or null if it is not ready within `ms` or its setup failed.
// For actions bounded by a budget of their own (create a code, switch room).
export function waitForSignal(gate, ms) {
  const latch = gate.current()
  if (latch.ready) return Promise.resolve(latch.ready)
  let timer
  return Promise.race([
    latch.when().catch(() => null),
    new Promise((resolve) => { timer = setTimeout(() => resolve(null), ms) }),
  ]).finally(() => clearTimeout(timer))
}

// Why a code claim's pair timeout fired: a claim that never left the page
// ('unreached': the code is unused) or one the other side did not finish.
export function pairTimeoutReason(pending) {
  return pending?.claim && !pending.sent ? 'unreached' : 'timeout'
}

// Why an action bounded by a budget got no channel: 'final' when the setup
// failed after building its channel (only a reload helps), else 'unreached'
// (a timeout or a failed setup that a retry runs again).
export function signalUnavailable(gate) {
  return gate.failed && !gate.retryable ? 'final' : 'unreached'
}

// Early create clicks share one create only when they ask for the same code:
// the key is the typed keyword, trimmed and lowercased, or null for a plain
// "Create a code" (the UI passes the click event, not a string).
export function createKey(keyword) {
  return typeof keyword === 'string' ? keyword.trim().toLowerCase() : null
}
export function shareEarlyCreate(early, ready, keyword) {
  return !ready && !!early && early.key === createKey(keyword)
}

// A page opened on a room URL has no person acting to retry a failed setup, and
// a failed first fetch is often a moment's network change. The page retries
// itself: soon at first, then slower, a bounded number of times, then it stays
// failed (an action the person starts still re-runs the setup, see current()).
export const SETUP_RETRY_MAX = 5
const SETUP_RETRY_WAITS_MS = [500, 1500, 4000, 8000, 15000]
// `failures` = how many setups have failed so far on this mount, counting from 0.
export function setupRetryDelayMs(failures) {
  return failures < SETUP_RETRY_MAX ? SETUP_RETRY_WAITS_MS[failures] : null
}
