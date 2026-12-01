// How long an access request asks for: the browser twin of the CLI's
// cli/src/ask_window.rs, so "Custom" takes the same forms in both and echoes
// the same end time. Times are UTC. Pure.
//
// Forms: 30m · 3h · 2d · 2w · never · until 2026-12-15 [18:00] ·
// until fri [18:00] · until 18:00

export const FORMS = '30m · 3h · 2d · 2w · never · until 2026-12-15 · until fri 18:00'
const MAX_ASK_SECS = 365 * 86400
const UNITS = { s: 1, m: 60, h: 3600, d: 86400, w: 7 * 86400 }
const DAYS = { sun: 0, sunday: 0, mon: 1, monday: 1, tue: 2, tues: 2, tuesday: 2, wed: 3, wednesday: 3, thu: 4, thur: 4, thurs: 4, thursday: 4, fri: 5, friday: 5, sat: 6, saturday: 6 }
const WD = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
const MO = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

/** `30m` .. `2w` in seconds, or null. */
export function durationSecs(raw) {
  const m = /^\s*([0-9]+)\s*([smhdw])\s*$/.exec(String(raw))
  if (!m) return null
  const n = Number(m[1]) * UNITS[m[2]]
  return n > 0 && Number.isSafeInteger(n) ? n : null
}

function timeOf(t) {
  const m = /^([0-9]{1,2}):([0-9]{2})$/.exec(t || '')
  if (!m) return null
  const h = Number(m[1]), mi = Number(m[2])
  return h < 24 && mi < 60 ? h * 3600 + mi * 60 : null
}

function dayStart(sec) { return Math.floor(sec / 86400) * 86400 }

function parseUntil(rest, now) {
  const parts = rest.trim().split(/\s+/)
  if (!parts[0] || parts.length > 2) return null
  const [first, second] = parts
  const t = second === undefined ? 0 : timeOf(second)
  if (t === null) return null
  const date = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(first)
  if (date) {
    const y = Number(date[1]), mo = Number(date[2]) - 1, d = Number(date[3])
    const ms = Date.UTC(y, mo, d)
    const back = new Date(ms)
    if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo || back.getUTCDate() !== d) return null
    return ms / 1000 + t
  }
  if (first in DAYS) {
    const today = dayStart(now)
    const wd = new Date(today * 1000).getUTCDay()
    let day = today + ((DAYS[first] - wd + 7) % 7) * 86400
    if (day + t <= now) day += 7 * 86400
    return day + t
  }
  if (second === undefined) {
    const tt = timeOf(first)
    if (tt === null) return null
    const end = dayStart(now) + tt
    return end > now ? end : end + 86400
  }
  return null
}

/**
 * Parse a window at `now` (unix seconds): `{ ok: true, secs }` for a bounded
 * one, `{ ok: true, never: true }` for no end, or `{ ok: false, error }`
 * naming the valid forms.
 */
export function parseWindow(input, now) {
  const raw = String(input || '').trim().toLowerCase()
  const bad = { ok: false, error: `'${String(input || '').trim()}' is not a time I understand. Use one of: ${FORMS}` }
  if (!raw) return bad
  if (['never', 'no end', 'noend', 'forever'].includes(raw)) return { ok: true, never: true }
  if (raw.startsWith('until ')) {
    const end = parseUntil(raw.slice(6), now)
    if (end === null) return bad
    if (end <= now) return { ok: false, error: `${endText(end)} is already past. Use one of: ${FORMS}` }
    return { ok: true, secs: Math.min(end - now, MAX_ASK_SECS) }
  }
  const s = durationSecs(raw)
  return s === null ? bad : { ok: true, secs: Math.min(s, MAX_ASK_SECS) }
}

/** `Thu 4 Dec 04:15 UTC`. */
export function endText(sec) {
  const d = new Date(sec * 1000)
  const p = (n) => String(n).padStart(2, '0')
  return `${WD[d.getUTCDay()]} ${d.getUTCDate()} ${MO[d.getUTCMonth()]} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`
}

/** The wire `ask`: seconds, or 'never'. */
export function askWire(w) {
  return w.never ? 'never' : w.secs
}

/** `1h`, `3d`, `no end`. */
export function shortWord(w) {
  if (w.never) return 'no end'
  const s = w.secs
  if (s % (7 * 86400) === 0 && s >= 14 * 86400) return `${s / (7 * 86400)}w`
  if (s % 86400 === 0) return `${s / 86400}d`
  if (s % 3600 === 0) return `${s / 3600}h`
  if (s % 60 === 0) return `${s / 60}m`
  return `${s}s`
}

/** The custom line's echo: the exact end, or the forms. */
export function preview(input, now) {
  if (!String(input || '').trim()) return { ok: false, text: `e.g. ${FORMS}` }
  const w = parseWindow(input, now)
  if (!w.ok) return { ok: false, text: `use ${FORMS}` }
  return { ok: true, window: w, text: w.never ? '→ no end (until they revoke it)' : `→ until ${endText(now + w.secs)}` }
}

/** The request a refusal reports: the frame's `request`, else the reason's ` [request N: status]`. */
export function requestOf(refusal) {
  if (!refusal) return null
  const r = refusal.request
  if (r && Number.isInteger(r.id) && /^[a-z]{1,16}$/.test(r.status || '')) return { id: r.id, status: r.status }
  const m = / \[request ([0-9]+): ([a-z]{1,16})\]$/.exec(refusal.err || '')
  return m ? { id: Number(m[1]), status: m[2] } : null
}

/** Refusal codes an owner's approval can lift. */
export const ASKABLE = { 'shell-off': 1, 'not-granted': 1, revoked: 1 }
