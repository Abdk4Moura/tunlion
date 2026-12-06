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

// Send once the channel is ready, if the attempt is still the current one when
// it is: one attempt sends at most once, and an attempt that was abandoned or
// replaced meanwhile (a timeout, a second code) sends nothing. Resolves true
// when it sent, false when the attempt was stale; rejects when the channel
// failed, so the caller can say so.
export async function sendWhenReady(latch, isCurrent, send) {
  const sig = await latch.when()
  if (!isCurrent()) return false
  send(sig)
  return true
}
