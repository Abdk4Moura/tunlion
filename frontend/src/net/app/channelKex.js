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
// `send(bytes)` writes one raw message, and the timers can be replaced in tests.

/** The link version (the CLI's `channel::VERSION`): every description signal
 * names it as `link`, and a CLI refuses a description of another. */
export const LINK_VERSION = 2

/** How long the exchange may take once the channel is open (the CLI's KEX_DEADLINE). */
export const KEX_DEADLINE_MS = 20000

export class ChannelKex {
  /**
   * @param {object} o
   * @param {object} o.api          the wasm exports (ChannelOfferer, channelAnswer, channelRefusalLine)
   * @param {boolean} o.offerer     true on the side that created the channel
   * @param {{mine:string, theirs:string}} o.fps  both DTLS fingerprints, as the SDP names them
   * @param {(bytes:Uint8Array)=>void} o.send
   * @param {(keys:object)=>void} o.onKeyed      the wasm ChannelKeys
   * @param {(line:string)=>void} o.onRefused
   */
  constructor({ api, offerer, fps, send, onKeyed, onRefused, deadlineMs = KEX_DEADLINE_MS, setTimer = setTimeout, clearTimer = clearTimeout }) {
    this.api = api
    this.offerer = offerer
    this.fpOfferer = offerer ? fps.mine : fps.theirs
    this.fpAnswerer = offerer ? fps.theirs : fps.mine
    this.send = send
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
  }

  start() {
    this._timer = this.setTimer(
      () => this._refuse(`the other device did not answer the ML-KEM-768 link key exchange within ${Math.round(this.deadlineMs / 1000)}s`),
      this.deadlineMs,
    )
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
        keys = a.keys()
      }
    } catch (e) {
      return this._refuse(String(e?.message ?? e))
    }
    this._end()
    this.onKeyed(keys)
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
  }
}

/** Open one sealed message: {control: object} or {frame: ArrayBuffer}. Throws when it does not authenticate. */
export function openSealed(keys, data, decodeControl) {
  if (typeof data === 'string') throw new Error('a link message failed authentication')
  const out = keys.open(new Uint8Array(data))
  if (out[0] === 0) return { control: decodeControl(new TextDecoder().decode(out.subarray(1))) }
  return { frame: out.buffer.slice(out.byteOffset + 1, out.byteOffset + out.byteLength) }
}
