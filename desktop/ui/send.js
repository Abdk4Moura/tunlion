// Send a file: pick a file and a device, then the app runs
// `tunlion send PATH --to DEVICE --json`. It shows progress events when the
// CLI prints them, and the last line as the result.
const inv = (c, a) => window.__TUNLION_DESKTOP__.invoke(c, a)
const $ = (id) => document.getElementById(id)
let file = null
let to = null

const fromHash = /(?:^|[#&])file=([^&]*)/.exec(location.hash)
if (fromHash) setFile(decodeURIComponent(fromHash[1]))

function setFile(p) {
  file = p
  $('file').textContent = p || 'No file chosen'
  ready()
}
function ready() { $('go').disabled = !(file && to) }
function say(text, cls) { $('msg').textContent = text; $('msg').className = cls || '' }

$('choose').onclick = async () => { const p = await inv('pick_file'); if (p) setFile(p) }

async function loadDevices() {
  const v = await inv('devices')
  const box0 = $('devs')
  // No list: say why (tunlion refused, or did not answer), never "No devices yet".
  if (!v || (v.ok === false && v.error)) {
    box0.textContent = ''
    const p = document.createElement('p'); p.style.padding = '8px 10px'
    p.textContent = 'Couldn\'t list your devices: ' + ((v && v.error && v.error.message) || 'tunlion did not answer') + '.'
    box0.appendChild(p)
    return
  }
  const d = v.data || v
  const list = (d.devices || []).filter((x) => !x.state || x.state === 'active')
  const box = $('devs')
  box.textContent = ''
  if (!list.length) { const p = document.createElement('p'); p.style.padding = '8px 10px'; p.textContent = 'No devices yet. Pair one with Make a code.'; box.appendChild(p); return }
  list.sort((a, b) => (b.online ? 1 : 0) - (a.online ? 1 : 0))
  for (const x of list) {
    const b = document.createElement('button')
    b.dataset.testid = 'send-device'
    b.setAttribute('aria-pressed', 'false')
    const n = document.createElement('span'); n.textContent = x.name
    const s = document.createElement('span'); s.style.color = 'var(--sub)'; s.textContent = x.online ? (x.route === 'lan' ? 'local network' : 'online') : 'offline'
    b.append(n, s)
    b.onclick = () => {
      to = x.name
      for (const o of box.querySelectorAll('button')) o.setAttribute('aria-pressed', String(o === b))
      ready()
    }
    box.appendChild(b)
  }
}

function fmt(n) {
  if (!Number.isFinite(n)) return ''
  const u = ['B', 'KB', 'MB', 'GB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++ }
  return n.toFixed(i ? 1 : 0) + ' ' + u[i]
}

async function poll() {
  const s = await inv('send_status')
  const p = s.progress
  if (p) {
    const done = p.done ?? p.bytes ?? p.sent
    const total = p.total ?? p.size
    $('prog').hidden = false
    if (Number.isFinite(done) && Number.isFinite(total) && total > 0) {
      $('fill').style.width = Math.min(100, (100 * done) / total).toFixed(1) + '%'
      $('progtext').textContent = fmt(done) + ' of ' + fmt(total)
    } else {
      $('progtext').textContent = String(p.event || '')
    }
  }
  if (s.done) {
    $('cancel').hidden = true
    $('go').disabled = false
    const r = s.result || {}
    if (s.exit === 0 && r.ok !== false) {
      $('fill').style.width = '100%'
      say('Sent to ' + to + '.', 'ok')
    } else {
      say((r.error && (r.error.message || r.error)) || r.message || 'The send did not finish.', 'bad')
    }
    return
  }
  setTimeout(poll, 250)
}

$('go').onclick = async () => {
  say('')
  try {
    await inv('send_file', { path: file, to })
  } catch (e) { say(String(e), 'bad'); return }
  $('go').disabled = true
  $('cancel').hidden = false
  $('prog').hidden = false
  $('fill').style.width = '0'
  $('progtext').textContent = 'Connecting to ' + to + '…'
  poll()
}
$('cancel').onclick = () => inv('cancel_send')

loadDevices()
