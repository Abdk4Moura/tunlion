// The device's keepalive on a link's session channel, answered by this page.
//
// A device judges a link by whether its peer speaks on the channel sessions
// ride (the transport's `keepalive_silence_ms`, `DC_PEER_SILENT`), not by the
// heartbeat lane alone. A device speaks by its own 5 s keepalive; a page
// answers the device's, as the message arrives: its own timers are throttled
// to once a minute in a hidden tab, a message handler is not.

// The frame: the same one a device sends, which every device accepts on any
// link (temporary sessions included).
export const KEEPALIVE = Object.freeze({ type: 'ping', reason: 'keepalive' })

// At most one answer per gap: two pages answering each other's answers would
// otherwise never stop. Under the device's 5 s period, so every device
// keepalive is answered.
export const KEEPALIVE_ANSWER_GAP_MS = 4000

// The answer to control `msg` arriving at `now` (ms) when the last answer went
// at `lastAt` (null: never), or null. Pure.
export function keepaliveAnswer(msg, now, lastAt) {
  if (msg?.type !== KEEPALIVE.type || msg?.reason !== KEEPALIVE.reason) return null
  if (lastAt != null && now - lastAt < KEEPALIVE_ANSWER_GAP_MS) return null
  return { ...KEEPALIVE }
}
