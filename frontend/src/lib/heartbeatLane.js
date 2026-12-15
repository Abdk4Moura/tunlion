// An authenticated, expiring I/O lane. Reachability and RTT are the link
// manager's decisions, never inferred from this channel's readyState.
export const HEARTBEAT_LABEL = 'tunlion-heartbeat-v1'
export const HEARTBEAT_CAPABILITY = 'heartbeat-lane-v1'
const MAX_LIFETIME = 750
const MAGIC = [255, 84, 76, 72, 1]
const FRAME_LEN = 14
const PACKET_LEN = FRAME_LEN + 32

export class HeartbeatLane {
  // `writer(frame)` seals and sends (PeerLink owns every channel write,
  // as it does for control); this lane only frames and demultiplexes.
  constructor(keys, onAck, onEcho, writer) {
    this.keys = keys
    this.onAck = onAck
    this.onEcho = onEcho
    this.writer = writer
  }

  create(pc) {
    if (this.channel) return
    this.attach(pc.createDataChannel(HEARTBEAT_LABEL, { ordered: false, maxPacketLifeTime: MAX_LIFETIME }))
  }

  attach(channel) {
    if (this.channel || channel.ordered || !channel.maxPacketLifeTime || channel.maxPacketLifeTime > MAX_LIFETIME) {
      channel.close()
      return
    }
    this.channel = channel
    channel.binaryType = 'arraybuffer'
    channel.onmessage = ({ data }) => {
      const receivedMs = performance.now()
      if (!(data instanceof ArrayBuffer) || data.byteLength !== PACKET_LEN) return
      const frame = this.keys.openHeartbeat(new Uint8Array(data))
      if (frame?.length !== FRAME_LEN || !MAGIC.every((value, i) => frame[i] === value)) return
      const nonce = new DataView(frame.buffer, frame.byteOffset, FRAME_LEN).getBigUint64(6)
      if (frame[5] === 0) {
        if (this.send(1, nonce)) this.onEcho?.()
      }
      else if (frame[5] === 1) this.onAck(nonce, receivedMs)
    }
  }

  send(kind, nonce) {
    const channel = this.channel
    if (channel?.readyState !== 'open' || channel.bufferedAmount > PACKET_LEN * 4) return false
    const frame = new Uint8Array(FRAME_LEN)
    frame.set(MAGIC)
    frame[5] = kind
    new DataView(frame.buffer).setBigUint64(6, nonce)
    return this.writer(frame)
  }

  close() {
    if (!this.channel) return
    this.channel.onmessage = null
    this.channel.close()
  }
}
