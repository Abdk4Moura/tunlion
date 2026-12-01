// Make a code to share, for one of two kinds: a device of mine or a person.
// It uses the same dashboard API as the tray body (POST /api/code, then
// GET /api/code until the code is used or cancelled), through the app's
// transport.
const t = window.__TUNLION_TRANSPORT__
const inv = (c, a) => window.__TUNLION_DESKTOP__.invoke(c, a)
const $ = (id) => document.getElementById(id)
let kind = 'device'

function say(text, cls) { $('msg').textContent = text || ''; $('msg').className = cls || '' }
function pick(k) {
  kind = k
  $('k-device').setAttribute('aria-pressed', String(k === 'device'))
  $('k-person').setAttribute('aria-pressed', String(k === 'person'))
  $('name').placeholder = k === 'device' ? 'phone' : 'dana'
}
$('k-device').onclick = () => pick('device')
$('k-person').onclick = () => pick('person')
$('name').oninput = () => { $('make').disabled = !$('name').value.trim() }

function drawQr(qr) {
  const box = $('qr')
  box.textContent = ''
  if (!qr || !qr.width) { box.hidden = true; return }
  box.hidden = false
  box.style.gridTemplateColumns = `repeat(${qr.width}, 1fr)`
  for (const c of qr.cells) {
    const i = document.createElement('i')
    if (c === '1') i.className = 'on'
    box.appendChild(i)
  }
}

let timer = null
async function watch() {
  const r = await t('GET', '/api/code')
  const j = r.json || {}
  if (j.active) { timer = setTimeout(watch, 1000); return }
  inv('set_busy', { on: false })
  $('wait').hidden = true
  $('cancel').hidden = true
  if (j.done) say(j.done.ok ? 'They used the code. You are paired.' : (j.done.message || 'The code ended.'), j.done.ok ? 'ok' : 'bad')
}

$('make').onclick = async () => {
  say('Making the code…')
  $('make').disabled = true
  const name = $('name').value.trim()
  const r = await t('POST', '/api/code', { kind, name })
  const j = r.json || {}
  if (!r.ok || !j.ok) { say(j.error || j.message || 'No code was made.', 'bad'); $('make').disabled = false; return }
  say('')
  $('form').hidden = true
  $('shown').hidden = false
  $('for').textContent = kind === 'device' ? `For your device ${j.name}:` : `For ${j.name}:`
  $('words').textContent = j.code
  drawQr(j.qr)
  inv('set_busy', { on: true })
  watch()
}
$('copy').onclick = async () => { try { await navigator.clipboard.writeText($('words').textContent); say('Copied.', 'ok') } catch (e) { say('Copy did not work here; select the words instead.') } }
$('cancel').onclick = async () => {
  clearTimeout(timer)
  await t('POST', '/api/code/cancel', {})
  inv('set_busy', { on: false })
  say('Cancelled.')
  $('wait').hidden = true
  $('cancel').hidden = true
}
