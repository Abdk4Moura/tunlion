// The dashboard talks only to the device that served it (same origin). The
// one-time secret arrives in the URL fragment, is traded once for an HttpOnly
// session cookie, and is wiped from the address bar straight away.
//
// Every call goes through one transport, so a page that is not served by
// `tunlion dashboard` (the tray, inside a desktop shell) can swap it: the
// shell sets `window.__TUNLION_TRANSPORT__` before the page loads, or calls
// setTransport(). A transport is
//   async (method, path, body) => ({ ok, status, json })
// where `ok` is the HTTP-level success and `json` the parsed reply or null.
// The default is fetch against the same origin.

async function fetchTransport(method, path, body) {
  const init = { method, credentials: 'same-origin' }
  if (body !== undefined) {
    init.headers = { 'Content-Type': 'application/json' }
    init.body = JSON.stringify(body)
  }
  const r = await fetch(path, init)
  const json = await r.json().catch(() => null)
  return { ok: r.ok, status: r.status, json }
}

let transport = (typeof window !== 'undefined' && typeof window.__TUNLION_TRANSPORT__ === 'function') ? window.__TUNLION_TRANSPORT__ : fetchTransport

export function setTransport(t) { transport = typeof t === 'function' ? t : fetchTransport }
export const usesFetch = () => transport === fetchTransport

// The fragment's parts other than the secret: a screen to open, such as
// `asks` or `device=web-vps` (the tray links into the window this way).
export function fragmentRoute(hash) {
  const parts = String(hash || '').replace(/^#/, '').split('&').filter((x) => x && !/^k=/.test(x))
  return parts.join('&')
}

export async function signIn() {
  const m = /(?:^|[#&])k=([0-9a-f]{64})(?:&|$)/.exec(location.hash || '')
  // Clear the secret whatever happens: it must not linger in history. A
  // route next to it (`#asks&k=...`) stays.
  if (location.hash) {
    const rest = fragmentRoute(location.hash)
    history.replaceState(null, '', location.pathname + (rest ? '#' + rest : ''))
  }
  if (!m) {
    // Maybe already signed in (a reload keeps the cookie, or the shell's
    // transport holds the session).
    const r = await transport('GET', '/api/state')
    if (r.ok) return { ok: true }
    return { ok: false, error: 'Open the dashboard from the link `tunlion dashboard` prints. Each link works once.' }
  }
  const r = await transport('POST', '/api/session', { secret: m[1] })
  const j = r.json || {}
  return r.ok ? { ok: true } : { ok: false, error: j.error || 'That link did not work. Run tunlion dashboard again.' }
}

export async function getState() {
  const r = await transport('GET', '/api/state')
  const j = r.json
  if (!r.ok || !j) throw new Error((j && j.error) || 'The dashboard stopped answering.')
  return j
}

async function post(path, body) {
  const r = await transport('POST', path, body)
  return r.json || { ok: false, error: 'No answer.' }
}

export const act = (verb, args) => post('/api/act', { verb, ...args })
export const invite = (args) => post('/api/invite', args)
export const startCode = (args) => post('/api/code', args)
export const cancelCode = () => post('/api/code/cancel', {})
export async function codeStatus() {
  const r = await transport('GET', '/api/code')
  return r.json || { ok: false }
}
