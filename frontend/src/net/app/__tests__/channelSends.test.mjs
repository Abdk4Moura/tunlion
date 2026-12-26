// node frontend/src/net/app/__tests__/channelSends.test.mjs
//
// The browser half of "nothing unsealed after keying" (the CLI's
// only_the_key_exchange_and_the_write_gate_write_to_a_channel): every write to
// a DataChannel in the app is either one of the two key exchange messages or
// a sealed message. A new write elsewhere fails this until it is checked.
// Plus: one channel per connection, keyed once.
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PeerLink } from '../../../lib/webrtc.js'

let ok = true
const check = (label, cond, detail = '') => {
  if (!cond) { console.log(`  !! ${label} ${detail}`); ok = false }
  else console.log(`  ${label}: OK`)
}

const SRC = fileURLToPath(new URL('../../../', import.meta.url))
function files(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    if (statSync(p).isDirectory()) return n === '__tests__' || n === 'pake' ? [] : files(p)
    return /\.(js|jsx|mjs)$/.test(n) ? [p] : []
  })
}
// A write to a channel: `channel.send(`, `.channel?.send(`, `_raw.send(`, `ch.send(`.
const WRITE = /\b(channel|_raw|ch)\??\.send\(/
// The key exchange writes its own two messages (ChannelKex.send, which waits
// for the channel to open and refuses one that closed).
const ALLOWED_KEX = ['this.channel.send(bytes)']
const bad = []
let sealed = 0
for (const f of files(SRC)) {
  readFileSync(f, 'utf8').split('\n').forEach((line, i) => {
    const t = line.trim()
    if (t.startsWith('//') || !WRITE.test(t)) return
    if (/_keys\.seal(Control|Frame|Heartbeat)\(/.test(t)) { sealed++; return }
    if (ALLOWED_KEX.includes(t)) return
    bad.push(`${relative(SRC, f)}:${i + 1}: ${t}`)
  })
}
check('every channel write is sealed or a key exchange message', bad.length === 0, '\n    ' + bad.join('\n    '))
check('  and the scan found the sealed writes it pins', sealed >= 4, `(${sealed})`)

// One channel per connection: a second one is refused and closes the link.
{
  let refused = null
  let closedSecond = false
  const fake = {
    id: 'peer-000001',
    _raw: { label: 'tunlion' },
    polite: true,
    _refuseLink(line) { refused = line },
  }
  PeerLink.prototype._setChannel.call(fake, { label: 'tunlion', close() { closedSecond = true } })
  check('a second channel is refused', /second data channel/.test(refused || ''), String(refused))
  check('  and closed', closedSecond)
  check('  and the first one stays the link', fake._raw.label === 'tunlion' && !fake._raw.close)
  refused = null
  const keyed = { _closed: false, _raw: 'ch', _keys: {}, id: 'p', _refuseLink(line) { refused = line } }
  PeerLink.prototype._onKeyed.call(keyed, 'ch', {})
  check('a keyed link is never re-keyed', /second data channel/.test(refused || ''))
}

if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('channel sends: all checks pass')
