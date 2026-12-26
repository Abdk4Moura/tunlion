// The browser half of the link key exchange (crates/filament-pair/src/channel.rs,
// run here through the wasm module, the same code the CLI runs).
//
// Before a DataChannel carries anything else, its two ends run an ML-KEM-768
// exchange over it: the side that created the channel sends an offer (its
// encapsulation key), the other answers with a ciphertext. Every later message
// is sealed with keys derived from that exchange and both DTLS fingerprints.
// A first message that is not part of the exchange is a peer without it, and
// the link is refused with the shared sentence; so is a peer that stays silent
// past the deadline. Nothing is ever sent unsealed after the exchange.
//
// Pure apart from what is injected: `api` is the wasm module's exports,
// `channel` is the DataChannel (readyState, send, open/close events), and the
// timers can be replaced in tests.
//
// Every write follows the channel's real state: a message written before the
// channel opens waits for its open event, and a channel that closes (or is
// closing when a message is due) ends the exchange with CHANNEL_CLOSED rather
// than the browser's send() exception, and without waiting out the deadline.

/** The link version (the CLI's `channel::VERSION`): every description signal
 * names it as `link`, and a CLI refuses a description of another. */
export const LINK_VERSION = 2

/** How long the exchange may take once the channel is open (the CLI's KEX_DEADLINE). */
export const KEX_DEADLINE_MS = 20000

/** The refusal when the channel closes before the exchange finished. */
export const CHANNEL_CLOSED = 'the channel closed during the ML-KEM-768 link key exchange'

export class ChannelKex {
  /**
   * @param {object} o
   * @param {object} o.api          the wasm exports (ChannelOfferer, channelAnswer, channelRefusalLine)
   * @param {boolean} o.offerer     true on the side that created the channel
   * @param {{mine:string, theirs:string}} o.fps  both DTLS fingerprints, as the SDP names them
   * @param {{readyState:string, send:(b:Uint8Array)=>void, addEventListener:Function, removeEventListener:Function}} o.channel
   * @param {(keys:object)=>void} o.onKeyed      the wasm ChannelKeys
   * @param {(line:string)=>void} o.onRefused
   */
  constructor({ api, offerer, fps, channel, onKeyed, onRefused, deadlineMs = KEX_DEADLINE_MS, setTimer = setTimeout, clearTimer = clearTimeout }) {
    this.api = api
    this.offerer = offerer
    this.fpOfferer = offerer ? fps.mine : fps.theirs
    this.fpAnswerer = offerer ? fps.theirs : fps.mine
    this.channel = channel
    this._pending = [] // messages due before the channel opened
    this._onOpen = () => this._flush()
    this._onClose = () => this._refuse(CHANNEL_CLOSED)
    this.onKeyed = onKeyed
    this.onRefused = onRefused
    this.deadlineMs = deadlineMs
    // Called as plain functions: a browser's setTimeout throws "Illegal
    // invocation" when called as a method of this object.
    this.setTimer = (fn, ms) => setTimer(fn, ms)
    this.clearTimer = (t) => clearTimer(t)
    this.done = false
    this._offerer = null
    this._timer = null
    this._keysAfterFlush = null
  }

  start() {
    this._timer = this.setTimer(
      () => this._refuse(`the other device did not answer the ML-KEM-768 link key exchange within ${Math.round(this.deadlineMs / 1000)}s`),
      this.deadlineMs,
    )
    this.channel.addEventListener('open', this._onOpen)
    this.channel.addEventListener('close', this._onClose)
    if (this.offerer) {
      this._offerer = new this.api.ChannelOfferer()
      this.send(this._offerer.offer())
    }
  }

  /** The peer's first message (an ArrayBuffer, or a string from a peer without the exchange). */
  onMessage(data) {
    if (this.done) return
    if (typeof data === 'string') return this._refuse(this.api.channelRefusalLine())
    const msg = new Uint8Array(data)
    let keys
    try {
      if (this.offerer) {
        keys = this._offerer.finish(msg, this.fpOfferer, this.fpAnswerer)
      } else {
        const a = this.api.channelAnswer(msg, this.fpOfferer, this.fpAnswerer)
        // The answer goes out before anything sealed, so the peer keys first.
        this.send(a.answer())
        if (this.done) return // the channel closed: refused, never keyed
        keys = a.keys()
      }
    } catch (e) {
      return this._refuse(String(e?.message ?? e))
    }
    // Keyed only once the answer is on the wire: nothing sealed may pass it.
    if (this._pending.length) {
      this._keysAfterFlush = keys
      return
    }
    this._end()
    this.onKeyed(keys)
  }

  /** Write one message, or hold it until the channel opens. */
  send(bytes) {
    if (this.done) return
    const state = this.channel.readyState
    if (state === 'connecting') {
      this._pending.push(bytes)
      return
    }
    if (state !== 'open') return this._refuse(CHANNEL_CLOSED)
    try {
      this.channel.send(bytes)
    } catch (e) {
      // Only a channel that stopped being open makes send() throw here.
      if (this.channel.readyState !== 'open') return this._refuse(CHANNEL_CLOSED)
      throw e
    }
  }

  _flush() {
    const pending = this._pending
    this._pending = []
    pending.forEach((b) => this.send(b))
    const keys = this._keysAfterFlush
    if (keys && !this.done) {
      this._keysAfterFlush = null
      this._end()
      this.onKeyed(keys)
    }
  }

  /** Stop without a verdict (the link closed). */
  cancel() {
    this._end()
  }

  _refuse(line) {
    if (this.done) return
    this._end()
    this.onRefused(line)
  }

  _end() {
    this.done = true
    if (this._timer != null) this.clearTimer(this._timer)
    this._timer = null
    this._pending = []
    this._keysAfterFlush = null
    this.channel.removeEventListener('open', this._onOpen)
    this.channel.removeEventListener('close', this._onClose)
  }
}

/** Open one sealed message: {control: object} or {frame: ArrayBuffer}. Throws when it does not authenticate. */
export function openSealed(keys, data, decodeControl) {
  if (typeof data === 'string') throw new Error('a link message failed authentication')
  const out = keys.open(new Uint8Array(data))
  if (out[0] === 0) return { control: decodeControl(new TextDecoder().decode(out.subarray(1))) }
  return { frame: out.buffer.slice(out.byteOffset + 1, out.byteOffset + out.byteLength) }
}
