// The tray body: what a desktop shell shows from its icon. Three views (main,
// Make a code, Send a file) at a fixed popover size, about 340 x 640.
//
// It reads and writes through the same API as the dashboard window and shows
// the same rows, so the two never disagree. It imports only api.js and
// model.js from the dashboard; its few UI atoms live here so the bundle stays
// small. "Open tunlion" and "Details" open the dashboard window on a screen
// (`/#asks`, `/#device=<name>`).
import React from 'react'
import { signIn, getState, act, startCode, cancelCode, codeStatus } from '../dashboard/api.js'
import { rows as toRows, utc, ago, capWord, byPresence, counts } from '../dashboard/model.js'

const SANS = "system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
const MONO = "ui-monospace, 'SFMono-Regular', Menlo, Consolas, 'Liberation Mono', monospace"
// The browser UI's tokens (frontend/src/ui/theme.js), the subset the tray uses.
const THEMES = {
  light: { mode: 'light', bg: '#f7f6f2', surf: '#ffffff', ink: '#1d1c1a', sub: '#5d5a53', rule: '#dedad0', soft: '#efede6', acc: '#d55c13', ok: '#137738', bad: '#af3b43', inv: '#ffffff' },
  dark: { mode: 'dark', bg: '#141412', surf: '#1d1c1a', ink: '#f2efe6', sub: '#a29e94', rule: '#33312d', soft: '#26251f', acc: '#e36927', ok: '#73c385', bad: '#f58a8b', inv: '#141412' },
}
// How long Accept grants: the ask's `accept`, which the CLI fills from its
// one rule (api_types::accept_window) for every surface: what the device
// asked for when that is a plain length of at most 30 days, else 1 hour when
// it named none or asked for no end. `accept: null` means the owner picks
// (an ask in seconds or past 30 days): the select starts at 1 hour and does
// not offer the asked length. No end is never granted here: it is confirmed
// in the dashboard (Details). A row from an older CLI has no `accept`; the
// fallback applies the same rule.
const DUR_RE = /^[1-9]\d{0,4}[mhdw]$/
const SECS = { m: 60, h: 3600, d: 86400, w: 7 * 86400 }
const MAX_SECS = 30 * 86400
export function trayFor(a) {
  if (a && Object.prototype.hasOwnProperty.call(a, 'accept')) return a.accept || null
  const w = a && a.wants
  if (!w || w === 'never') return '1h'
  return DUR_RE.test(w) && parseInt(w, 10) * SECS[w.slice(-1)] <= MAX_SECS ? w : null
}
const UNIT = { m: 'minute', h: 'hour', d: 'day', w: 'week' }
// `3d` -> `3 days`; anything else as given.
export function durWords(d) {
  const m = /^(\d+)([mhdw])$/.exec(d || '')
  if (!m) return d
  return `${m[1]} ${UNIT[m[2]]}${m[1] === '1' ? '' : 's'}`
}
// Minutes left until local midnight, as a `--for` value (at least 1m).
export function untilMidnight(now = new Date()) {
  const end = new Date(now); end.setHours(24, 0, 0, 0)
  return `${Math.max(1, Math.ceil((end - now) / 60000))}m`
}
// The lengths Accept can grant for ask `a`: the default first when it is
// not one of the usual four, then 1 hour, today, 7 days, 30 days.
export function lengths(a) {
  const usual = [{ v: '1h', label: '1 hour' }, { v: 'today', label: 'Today' }, { v: '7d', label: '7 days' }, { v: '30d', label: '30 days' }]
  const asked = trayFor(a)
  return !asked || usual.some((x) => x.v === asked) ? usual : [{ v: asked, label: durWords(asked) }, ...usual]
}
// Where the select starts: the default when there is one, else 1 hour.
// What the select shows is always what Accept sends.
export function startLength(a) {
  return trayFor(a) || '1h'
}
// The CLI's own words for an approval (`requests approve`), without its
// leading check mark: they name the real end, also when nothing changed.
export function approvedText(message) {
  const t = String(message || '').split('\n').map((l) => l.trim()).filter(Boolean).join(' ')
  return t.replace(/^[^A-Za-z0-9]+\s*/, '')
}
// The ask a notification was clicked for (set by the desktop shell).
const focusAsk = () => {
  const v = typeof window !== 'undefined' ? window.__TUNLION_FOCUS_ASK__ : undefined
  return Number.isInteger(v) ? v : null
}
const EXTEND_DAYS = 7
const ENDED_TEXT = 'This invitation has ended; send a new code.'
const ENDED_RE = /invitation has ended/
// `grant --for` changes only the end of access that exists and is not denied.
const NO_ACCESS_RE = /has no \S+ access to extend; grant it first/
const noAccess = (name) => `${name} has no access to extend; grant it first.`
const MAX_DEVICES = 6

const Ctx = React.createContext(THEMES.dark)
const useT = () => React.useContext(Ctx)

// The person's pick in the dashboard (same origin, same key), else the system.
function useTheme() {
  const read = () => {
    let picked = null
    try { picked = localStorage.getItem('tl-dash-theme') } catch (e) { /* private window */ }
    if (picked === 'light' || picked === 'dark') return picked
    try { return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark' } catch (e) { return 'dark' }
  }
  const [mode, setMode] = React.useState(read)
  React.useEffect(() => {
    const f = () => setMode(read())
    let mq
    try { mq = window.matchMedia('(prefers-color-scheme: light)'); mq.addEventListener('change', f) } catch (e) { /* old engine */ }
    window.addEventListener('storage', f)
    return () => { window.removeEventListener('storage', f); try { mq.removeEventListener('change', f) } catch (e) { /* none */ } }
  }, [])
  return THEMES[mode]
}

export function dashboardUrl(route) {
  return new URL('/' + (route ? '#' + route : ''), location.href).href
}

// A desktop shell sets window.__TUNLION_SHELL__ = { openWindow(route), quit() }
// before the page loads; in a plain browser the window is the dashboard tab.
const shell = () => (typeof window !== 'undefined' && window.__TUNLION_SHELL__) || null

function openWindow(route) {
  const sh = shell()
  if (sh && typeof sh.openWindow === 'function') return sh.openWindow(route || '')
  window.open(dashboardUrl(route), 'tunlion-dashboard')
}

const shortDate = (secs) => utc(secs).replace(/ \d\d:\d\d UTC$/, '')

// ---------------------------------------------------------------------------
// Atoms

function Mark({ size = 20, anim }) {
  const T = useT()
  const small = size < 24
  const cls = anim === 'knock' ? 'tl-knock' : anim === 'pulse' ? 'tl-pulse' : undefined
  return (
    <svg width={size} height={size} viewBox="0 0 80 80" style={{ display: 'block', flexShrink: 0 }} aria-hidden="true" data-anim={anim || 'none'}>
      {small
        ? <path d="M10 80 V26 Q10 8 28 8 H52 Q70 8 70 26 V80" fill="none" stroke={T.ink} strokeWidth="16" />
        : <path d="M12 74 V24 Q12 10 26 10 H54 Q68 10 68 24 V74" fill="none" stroke={T.ink} strokeWidth="10" />}
      {small
        ? <rect className={cls} x="31" y="42" width="18" height="38" fill={T.acc} />
        : <rect className={cls} x="33" y="46" width="14" height="28" fill={T.acc} />}
    </svg>
  )
}

function Btn({ children, onClick, pri, full, disabled, testid, label }) {
  const T = useT()
  return (
    <button type="button" className="tl-focus" data-testid={testid} aria-label={label} disabled={disabled} onClick={disabled ? undefined : onClick}
      style={{ font: `${pri ? 600 : 500} 13px ${SANS}`, minHeight: 32, padding: '0 12px', borderRadius: 6, border: '1px solid ' + (pri ? T.ink : T.rule), background: pri ? T.ink : T.surf, color: pri ? T.inv : T.ink, cursor: disabled ? 'default' : 'pointer', whiteSpace: 'nowrap', width: full ? '100%' : 'auto', opacity: disabled ? 0.5 : 1 }}>{children}</button>
  )
}

function Link({ children, onClick, strong, testid, style }) {
  const T = useT()
  return <button type="button" className="tl-focus" data-testid={testid} onClick={onClick} style={{ border: 0, background: 'none', color: strong ? T.ink : T.sub, font: `${strong ? 600 : 500} 13px ${SANS}`, cursor: 'pointer', padding: '6px 0', minHeight: 32, ...style }}>{children}</button>
}

function Head({ children, right }) {
  const T = useT()
  return <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5, fontWeight: 600, color: T.sub, letterSpacing: '.04em', textTransform: 'uppercase', padding: '14px 0 4px' }}>{children}{right}</div>
}

// Waiting on the other side: the pulse, inline.
function Wait({ children, testid }) {
  const T = useT()
  return <span data-testid={testid} style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: T.ink }}><Mark size={14} anim="pulse" />{children}</span>
}

function Applied({ children }) {
  const T = useT()
  return <span data-testid="applied" style={{ display: 'inline-flex', alignItems: 'center', gap: 8, font: `600 12px ${MONO}`, color: T.ok }}><span style={{ width: 8, height: 8, borderRadius: 2, background: T.ok, flexShrink: 0 }} /><span>{children}</span></span>
}

function Row({ children, onClick, testid, label }) {
  const st = { display: 'flex', alignItems: 'center', gap: 10, padding: '7px 8px', margin: '0 -8px', borderRadius: 6, minHeight: 36, width: 'calc(100% + 16px)', border: 0, background: 'transparent', color: 'inherit', font: 'inherit', textAlign: 'left' }
  if (!onClick) return <div data-testid={testid} style={st}>{children}</div>
  return <button type="button" className="tl-focus tl-row" data-testid={testid} aria-label={label} onClick={onClick} style={{ ...st, cursor: 'pointer' }}>{children}</button>
}

function Back({ label, onBack }) {
  const T = useT()
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6, paddingBottom: 4 }}>
      {onBack && <button type="button" className="tl-focus" onClick={onBack} aria-label="Back" style={{ border: 0, background: 'none', color: T.sub, cursor: 'pointer', font: `500 15px ${SANS}`, padding: '2px 6px 2px 0', minHeight: 32 }}>←</button>}
      <b style={{ fontSize: 14 }}>{label}</b>
    </div>
  )
}

function Line({ children }) {
  const T = useT()
  return <div data-testid="plain-line" style={{ font: `500 11.5px/1.45 ${MONO}`, color: T.sub, overflowWrap: 'anywhere' }}>{children}</div>
}

function Status({ msg }) {
  const T = useT()
  if (!msg) return null
  return <div role="status" data-testid="tray-status" style={{ fontSize: 12.5, lineHeight: 1.4, color: msg.bad ? T.bad : T.sub, padding: '8px 0 0', whiteSpace: 'pre-line' }}>{msg.ok ? <Applied>{msg.text}</Applied> : msg.text}</div>
}

// ---------------------------------------------------------------------------
// Main

function Main({ S, go, codeWaiting, onQuit, say, msg }) {
  const T = useT()
  const { state, rs } = S
  const me = state.me.name
  const live = rs.filter((r) => r.group !== 'gone')
  const devs = live.slice().sort(byPresence)
  // Your own devices, as the dashboard and `requests --json` count them.
  const c = counts(rs)
  const soon = live.filter((r) => r.until && r.until - state.now < 7 * 86400)
  const asks = state.requests || []
  const [busy, setBusy] = React.useState(null)
  // The length picked per ask id; unset means startLength(a).
  const [len, setLen] = React.useState({})
  const focus = React.useMemo(focusAsk, [])
  const focusRef = React.useRef(null)
  React.useEffect(() => {
    if (focusRef.current) focusRef.current.scrollIntoView({ block: 'center' })
  }, [asks.length])
  const [confirming, setConfirming] = React.useState(null)
  // Extend 7 days: 7 days past the current end, sent as minutes from now
  // through the dashboard's `extend` (`grant <device> <cap> --for`).
  const extendTo = (r) => Math.max(r.until, state.now) + EXTEND_DAYS * 86400
  const extend = async (r) => {
    const to = extendTo(r)
    const dur = `${Math.ceil((to - state.now) / 60)}m`
    // An invitation has one end, so one call moves it; otherwise each
    // capability that has an end gets the new one.
    const caps = r.invited ? r.caps.slice(0, 1) : r.live.filter((c) => c.valid_until).map((c) => c.action)
    setBusy('extend-' + r.name)
    let res = { ok: true }
    for (const cap of caps) {
      res = await act('extend', { device: r.name, cap, for: dur })
      if (!res.ok) break
    }
    setBusy(null)
    setConfirming(null)
    await S.refresh()
    const why = res.message || ''
    if (!res.ok) say({ bad: true, text: ENDED_RE.test(why) ? ENDED_TEXT : NO_ACCESS_RE.test(why) ? why.replace(/^[\s\S]*?(\S+ has no \S+ access to extend; grant it first)[\s\S]*$/, '$1.') : (res.error || why || 'That did not work.') })
    else say({ ok: true, text: `Applied on ${me}. ${r.name}'s access now ends ${utc(to)}.` })
  }
  const answer = async (a, yes) => {
    setBusy(a.id)
    const pick = len[a.id] || startLength(a)
    const dur = pick === 'today' ? untilMidnight() : pick
    const how = pick === 'today' ? 'until midnight' : `for ${durWords(pick)}`
    const r = yes
      ? await act('approve', { id: a.id, cap: a.capability, for: dur })
      : await act('deny', { id: a.id })
    setBusy(null)
    await S.refresh()
    if (!r.ok) say({ bad: true, text: r.error || r.message || 'That did not work.' })
    // What the CLI said: it names the real end, including when the device
    // already held it longer or an earlier end clamps it.
    else say(yes ? { ok: true, text: approvedText(r.message) || `Applied on ${me}. ${a.peer} can use ${capWord(a.capability)} ${how}.` } : { text: 'Declined. Nothing changed.' })
  }
  return (
    <div data-testid="tray-main">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <Mark size={20} anim={codeWaiting ? 'pulse' : undefined} />
        <div style={{ flex: 1, minWidth: 0, display: 'grid', gap: 1 }}>
          <span style={{ fontSize: 14.5, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}><b>tunlion</b> <span style={{ color: T.sub }}>on {me}</span></span>
          <span style={{ fontSize: 12, color: T.sub }}>From the command line</span>
        </div>
        <span data-testid="online-count" style={{ fontSize: 12, color: T.sub, whiteSpace: 'nowrap' }}>{c.online == null ? `${c.total} ${c.total === 1 ? 'device' : 'devices'}` : `${c.online} of ${c.total} online`}</span>
      </div>
      {!state.daemon.answering && <div style={{ fontSize: 12.5, color: T.sub, paddingTop: 10, lineHeight: 1.4 }}>The background service is not answering, so asks and who is online can't be shown.</div>}

      {asks.length > 0 && (
        <div data-testid="asks">
          <Head right={<Mark size={13} anim="knock" />}>Waiting on you · {asks.length}</Head>
          {asks.map((a) => {
            const here = a.id === focus
            return (
              <div key={a.id} ref={here ? focusRef : undefined} data-testid="tray-ask" data-focused={here ? 'true' : undefined}
                style={{ display: 'grid', gap: 7, padding: here ? '7px 8px 9px' : '7px 0 9px', margin: here ? '4px -8px' : 0, borderBottom: '1px solid ' + T.rule, ...(here ? { border: '1px solid ' + T.acc, borderRadius: 6 } : {}) }}>
                <span style={{ fontSize: 13.5, lineHeight: 1.4 }}><b>{a.peer}</b> asks for {capWord(a.capability)} on {me}</span>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <select className="tl-focus" data-testid="tray-length" aria-label={`How long ${a.peer} gets ${capWord(a.capability)}`} disabled={busy === a.id}
                    value={len[a.id] || startLength(a)} onChange={(e) => setLen({ ...len, [a.id]: e.target.value })}
                    style={{ font: `500 13px ${SANS}`, minHeight: 32, padding: '0 6px', borderRadius: 6, border: '1px solid ' + T.rule, background: T.surf, color: T.ink }}>
                    {lengths(a).map((o) => <option key={o.v} value={o.v}>{o.label}</option>)}
                  </select>
                  <Btn testid="tray-decline" disabled={busy === a.id} onClick={() => answer(a, false)}>Decline</Btn>
                  <Btn pri testid="tray-accept" disabled={busy === a.id} onClick={() => answer(a, true)}>Accept</Btn>
                  <Link testid="tray-details" onClick={() => openWindow('asks')} style={{ marginLeft: 'auto', fontSize: 12.5 }}>Details</Link>
                </div>
              </div>
            )
          })}
          <div style={{ fontSize: 12, color: T.sub, paddingTop: 6 }}>Accept allows the length picked. No end is set in Details.</div>
        </div>
      )}
      <Status msg={msg} />
      {codeWaiting && <div style={{ paddingTop: 10 }}><Wait testid="code-pending">Your code for {codeWaiting} is waiting to be entered</Wait></div>}

      <Head>Devices</Head>
      {!devs.length && <div style={{ fontSize: 13, color: T.sub, padding: '4px 0' }}>No devices yet. Make a code to add one.</div>}
      {devs.slice(0, MAX_DEVICES).map((r) => (
        <Row key={r.name} testid="tray-device" label={r.name} onClick={() => openWindow('device=' + encodeURIComponent(r.name))}>
          <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: '50%', background: r.online ? T.ok : T.rule, flexShrink: 0 }} />
          <span style={{ flex: 1, fontSize: 13.5, color: r.online ? T.ink : T.sub, minWidth: 0, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{r.name} <span style={{ color: T.sub }}>· {{ mine: 'yours', temporary: 'temporary' }[r.group] || 'remembered'}</span></span>
          <span style={{ fontSize: 12, color: T.sub, whiteSpace: 'nowrap', flexShrink: 0 }}>{r.online ? (r.route === 'lan' ? 'local network' : 'online') : ago(state.now, r.lastSeen)}</span>
        </Row>
      ))}
      {devs.length > MAX_DEVICES && <Row testid="tray-all-devices" onClick={() => openWindow('devices')}><span style={{ fontSize: 13, color: T.sub }}>All {devs.length} devices and people…</span></Row>}

      {soon.length > 0 && (
        <div data-testid="ending-soon">
          <Head>Ending soon</Head>
          {soon.map((r) => (
            <div key={r.name} data-testid="tray-soon" style={{ display: 'grid', gap: 6, padding: '5px 0' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, minHeight: 40 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13.5, display: 'grid', gap: 1, lineHeight: 1.35 }}><span>{r.name}</span><span style={{ fontSize: 12, color: T.sub }}>{r.caps.map(capWord).join(', ') || 'nothing'} on {me} · ends {shortDate(r.until)}</span></span>
                {r.until > state.now && r.caps.length > 0 && confirming !== r.name && (
                  <Btn testid="tray-extend" disabled={busy === 'extend-' + r.name} label={`Extend ${r.name} by ${EXTEND_DAYS} days`} onClick={() => (r.invited ? setConfirming(r.name) : extend(r))}>Extend {EXTEND_DAYS} days</Btn>
                )}
              </div>
              {r.until <= state.now && <div data-testid="tray-ended" style={{ fontSize: 12.5, color: T.sub, lineHeight: 1.4 }}>{ENDED_TEXT}</div>}
              {r.until > state.now && r.caps.length === 0 && <div data-testid="tray-no-access" style={{ fontSize: 12.5, color: T.sub, lineHeight: 1.4 }}>{noAccess(r.name)}</div>}
              {confirming === r.name && (
                <div data-testid="tray-extend-confirm" style={{ display: 'grid', gap: 7 }}>
                  <span style={{ fontSize: 13, lineHeight: 1.4 }}>Extends all of {r.name}'s access to {utc(extendTo(r))}</span>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <Btn pri testid="tray-extend-go" disabled={busy === 'extend-' + r.name} onClick={() => extend(r)}>Extend</Btn>
                    <Btn testid="tray-extend-cancel" onClick={() => setConfirming(null)}>Cancel</Btn>
                  </div>
                </div>
              )}
            </div>
          ))}
          <div style={{ fontSize: 12, color: T.sub, paddingTop: 2, lineHeight: 1.4 }}>Extend adds {EXTEND_DAYS} days to the end. An invited device's access has one end for everything it allows.</div>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, paddingTop: 16 }}>
        <Btn full testid="go-send" onClick={() => go('send')}>Send a file…</Btn>
        <Btn full testid="go-code" onClick={() => go('code')}>Make a code…</Btn>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, borderTop: '1px solid ' + T.rule, marginTop: 14, paddingTop: 6 }}>
        <Link strong testid="open-window" onClick={() => openWindow('')}>Open tunlion</Link>
        <Link testid="quit" onClick={onQuit} style={{ marginLeft: 'auto' }}>Quit app</Link>
      </div>
      <div style={{ fontSize: 11.5, color: T.sub, textAlign: 'right' }}>tunlion keeps running from the command line.</div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Make a code: kind, name, then the phases asking > shown > waiting > done.

const KINDS = {
  person: { t: 'Someone can send me files', s: (me) => `You remember each other. They can send files to ${me}; nothing else until you allow it.`, line: (n, me) => `remembered · ${n} can use ${me} for: files · ${me} can use ${n} for: what ${n} allows` },
  device: { t: 'One of my devices joins', s: () => 'It joins your devices with files and folders. Shell stays off.', line: (n, me) => `my device · ${n} can use ${me} for: files, folders · ${me} can use ${n} for: what ${n} allows` },
}

function Code({ S, back, job, setJob }) {
  const T = useT()
  const me = S.state.me.name
  const [kind, setKind] = React.useState(null)
  const [name, setName] = React.useState('')
  const [err, setErr] = React.useState(null)
  const [copied, setCopied] = React.useState(false)
  const phase = job ? (job.phase || 'waiting') : kind ? 'name' : 'pick'
  const make = async () => {
    setErr(null)
    setJob({ phase: 'asking', name, kind })
    const r = await startCode({ kind, name })
    if (r.ok) setJob({ phase: 'shown', code: r.code, name: r.name, kind })
    else { setJob(null); setErr(r.error || r.message || 'That did not work.') }
  }
  const copyHide = async () => {
    let ok = false
    try { await navigator.clipboard.writeText(job.code); ok = true } catch (e) { /* shown once anyway */ }
    setCopied(ok)
    setJob({ ...job, code: null, phase: 'waiting' })
  }
  const cancel = async () => { await cancelCode(); setJob(null); setKind(null); setName('') }
  const reset = () => { setJob(null); setKind(null); setName(''); back() }
  const locked = phase === 'asking' || phase === 'shown' || phase === 'waiting'
  return (
    <div data-testid="tray-code" data-phase={phase} style={{ display: 'grid', gap: 10 }}>
      <Back label="Make a code to share" onBack={locked ? null : phase === 'name' ? () => setKind(null) : back} />
      {phase === 'pick' && (
        <div>
          {Object.entries(KINDS).filter(([k]) => k !== 'device' || S.state.me.owner).map(([k, v]) => (
            <Row key={k} testid={'kind-' + k} onClick={() => setKind(k)}>
              <span style={{ display: 'grid', gap: 2, flex: 1, minWidth: 0, lineHeight: 1.35 }}><span style={{ fontSize: 13.5 }}>{v.t}</span><span style={{ fontSize: 12, color: T.sub }}>{v.s(me)} {me} makes it.</span></span>
            </Row>
          ))}
          <Row testid="kind-more" onClick={() => openWindow('codes')}>
            <span style={{ display: 'grid', gap: 2, flex: 1, minWidth: 0, lineHeight: 1.35 }}><span style={{ fontSize: 13.5 }}>More options…</span><span style={{ fontSize: 12, color: T.sub }}>Invitations, end dates and templates, in the tunlion window</span></span>
          </Row>
        </div>
      )}
      {phase === 'name' && (
        <div style={{ display: 'grid', gap: 10 }}>
          <span style={{ fontSize: 13.5 }}>{KINDS[kind].t}</span>
          <label style={{ display: 'grid', gap: 5, fontSize: 12.5, fontWeight: 600 }}>What {me} calls them
            <input className="tl-input" data-testid="code-name" autoFocus value={name} placeholder={kind === 'device' ? 'phone' : 'dana'}
              onChange={(e) => setName(e.target.value.toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 32))}
              onKeyDown={(e) => { if (e.key === 'Enter' && name) make() }}
              style={{ minHeight: 34, borderRadius: 6, border: '1px solid ' + T.ink, background: T.surf, color: T.ink, padding: '0 10px', font: `13.5px ${SANS}` }} />
          </label>
          {err && <div role="alert" style={{ color: T.bad, fontSize: 12.5, whiteSpace: 'pre-line' }}>{err}</div>}
          <div><Btn pri testid="make-code" disabled={!name} onClick={make}>Make the code</Btn></div>
        </div>
      )}
      {phase === 'asking' && <Wait testid="code-asking">Making the code on {me}</Wait>}
      {phase === 'shown' && (<>
        <div data-testid="code-words" style={{ font: `600 21px ${MONO}`, letterSpacing: '.02em', color: T.ink, overflowWrap: 'anywhere' }}>{job.code}</div>
        <Line>{KINDS[job.kind].line(job.name, me)}</Line>
        <div style={{ fontSize: 12.5, color: T.sub, lineHeight: 1.45 }}>Shown once. Works once, and expires in 10 minutes if no one enters it. On their side: <code>tunlion join</code> and the code.</div>
        <div><Btn pri testid="copy-hide" onClick={copyHide}>Copy and hide</Btn></div>
      </>)}
      {phase === 'waiting' && (<>
        <span style={{ fontSize: 13, color: T.sub }}>{job.resumed ? `A code for ${job.name} is still open.` : copied ? "Copied. It won't be shown again." : "Hidden. It won't be shown again."}</span>
        <Wait testid="code-waiting">Waiting for them to enter it</Wait>
        <span style={{ fontSize: 12, color: T.sub, lineHeight: 1.4 }}>You can close this. It keeps waiting for up to 10 minutes.</span>
        <div><Btn testid="cancel-code" onClick={cancel}>Cancel code</Btn></div>
      </>)}
      {phase === 'done' && (<>
        {job.ok
          ? <><Applied>{job.name} is in</Applied><span style={{ fontSize: 13, color: T.sub, lineHeight: 1.4 }}>The code is used up. {job.name} now appears under Devices.</span></>
          : <div role="alert" style={{ fontSize: 13, color: T.bad, whiteSpace: 'pre-line', lineHeight: 1.4 }}>{job.message || 'The code was not used.'}</div>}
        <div><Btn testid="code-done" onClick={reset}>Done</Btn></div>
      </>)}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Send a file. The dashboard API has no send yet, so the choice is disabled
// and the tray gives the exact command for the device picked.

function Send({ S, back }) {
  const T = useT()
  const [to, setTo] = React.useState(null)
  const [copied, setCopied] = React.useState(false)
  const devs = S.rs.filter((r) => r.group !== 'gone').sort(byPresence)
  const cmd = to ? `tunlion send <file> --to ${to}` : ''
  const copy = async () => { try { await navigator.clipboard.writeText(cmd); setCopied(true) } catch (e) { setCopied(false) } }
  return (
    <div data-testid="tray-send" style={{ display: 'grid', gap: 10 }}>
      <Back label="Send a file" onBack={back} />
      <div style={{ fontSize: 13, color: T.sub, lineHeight: 1.45 }}>Sending from here is not available yet. Pick a device for the command to run in a terminal.</div>
      <div><Btn pri disabled testid="choose-file" label="Choose a file (not available yet)">Choose a file…</Btn></div>
      <div>
        <Head>Send to</Head>
        {!devs.length && <div style={{ fontSize: 13, color: T.sub }}>No devices yet.</div>}
        {devs.map((r) => (
          <Row key={r.name} testid="send-device" label={r.name} onClick={() => { setTo(r.name); setCopied(false) }}>
            <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: '50%', background: r.online ? T.ok : T.rule, flexShrink: 0 }} />
            <span style={{ flex: 1, fontSize: 13.5, color: r.online ? T.ink : T.sub, fontWeight: to === r.name ? 600 : 400 }}>{r.name}</span>
            <span style={{ fontSize: 12, color: T.sub }}>{r.online ? 'online' : ago(S.state.now, r.lastSeen)}</span>
          </Row>
        ))}
      </div>
      {to && (
        <div data-testid="send-command" style={{ display: 'grid', gap: 8 }}>
          <code style={{ display: 'block', padding: '8px 10px', borderRadius: 6, background: T.soft, color: T.ink, overflowWrap: 'anywhere' }}>{cmd}</code>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}><Btn onClick={copy}>Copy the command</Btn>{copied && <span style={{ fontSize: 12.5, color: T.sub }}>Copied.</span>}</div>
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Stopped, closed, signed out

function Stopped({ title, text, cmd }) {
  const T = useT()
  const [copied, setCopied] = React.useState(false)
  return (
    <div data-testid="tray-stopped" style={{ display: 'grid', gap: 12 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}><Mark size={20} /><b style={{ fontSize: 15 }}>{title}</b></div>
      <div style={{ fontSize: 13.5, lineHeight: 1.45 }}>{text}</div>
      {cmd && <>
        <code style={{ display: 'block', padding: '8px 10px', borderRadius: 6, background: T.soft, color: T.ink }}>{cmd}</code>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <Btn pri testid="copy-start" onClick={async () => { try { await navigator.clipboard.writeText(cmd); setCopied(true) } catch (e) { setCopied(false) } }}>Copy the command</Btn>
          {copied && <span style={{ fontSize: 12.5, color: T.sub }}>Copied.</span>}
        </div>
      </>}
    </div>
  )
}

export default function Tray() {
  const T = useTheme()
  const [auth, setAuth] = React.useState({ phase: 'signing' })
  const [state, setState] = React.useState(null)
  const [closed, setClosed] = React.useState(false)
  const [view, setView] = React.useState('main')
  const [job, setJob] = React.useState(null)
  const [msg, setMsg] = React.useState(null)
  const [quit, setQuit] = React.useState(false)
  const msgTimer = React.useRef(null)

  const refresh = React.useCallback(async () => {
    try { setState(await getState()); setClosed(false) } catch (e) { setClosed(true) }
  }, [])
  React.useEffect(() => {
    signIn().then((r) => { if (r.ok) { setAuth({ phase: 'in' }); refresh() } else setAuth({ phase: 'out', error: r.error }) })
  }, [refresh])
  React.useEffect(() => {
    if (auth.phase !== 'in') return
    const id = setInterval(refresh, 4000)
    return () => clearInterval(id)
  }, [auth.phase, refresh])
  React.useEffect(() => {
    const s = document.documentElement.style
    s.setProperty('--tl-bg', T.bg); s.setProperty('--tl-ring', T.ink); s.setProperty('--tl-soft', T.soft)
    s.colorScheme = T.mode
  }, [T])
  // A code still open from before (this tray or the window): resume waiting.
  React.useEffect(() => {
    if (auth.phase !== 'in') return
    codeStatus().then((j) => { if (j && j.active && j.code) setJob((cur) => cur || { phase: 'waiting', name: j.name, kind: j.kind, resumed: true }) })
  }, [auth.phase])
  const waiting = job && job.phase === 'waiting'
  React.useEffect(() => {
    if (!waiting) return
    const id = setInterval(async () => {
      const j = await codeStatus()
      if (j && j.ok && j.done) {
        setJob((cur) => (cur && cur.phase === 'waiting' ? { ...cur, phase: 'done', ok: j.done.ok, message: j.done.message } : cur))
        refresh()
      } else if (j && j.ok && !j.active && !j.done) setJob(null)
    }, 1500)
    return () => clearInterval(id)
  }, [waiting, refresh])

  const say = (m) => { clearTimeout(msgTimer.current); setMsg(m); msgTimer.current = setTimeout(() => setMsg(null), 6000) }
  const onQuit = () => {
    const sh = shell()
    if (sh && typeof sh.quit === 'function') return sh.quit()
    setQuit(true)
    try { window.close() } catch (e) { /* not ours to close */ }
  }

  let body
  if (auth.phase === 'signing') body = <Wait>Opening tunlion</Wait>
  else if (auth.phase === 'out') body = <Stopped title="Not signed in" text={`${auth.error} The tray shares the dashboard's sign-in: open the dashboard link first.`} cmd="tunlion dashboard" />
  else if (closed) body = <Stopped title="tunlion" text="The dashboard closed, so this can't reach tunlion. Run it again for a new link." cmd="tunlion dashboard" />
  else if (!state) body = <Wait>Loading</Wait>
  else if (!state.daemon.running) body = <Stopped title="tunlion" text="tunlion isn't running. Your devices can't reach this one, and asks wait until it starts." cmd="tunlion up --detach" />
  else if (quit) body = <Stopped title="tunlion" text="The tray closed. tunlion keeps running from the command line; close this window." />
  else {
    const S = { state, rs: toRows(state), refresh }
    const back = () => setView('main')
    body = view === 'send' ? <Send S={S} back={back} />
      : view === 'code' ? <Code S={S} back={back} job={job} setJob={setJob} />
      : <Main S={S} go={setView} codeWaiting={waiting ? job.name : null} onQuit={onQuit} say={say} msg={msg} />
  }
  return (
    <Ctx.Provider value={T}>
      <div data-testid="tray" data-theme={T.mode} style={{ height: '100%', overflowY: 'auto', overflowX: 'hidden', background: T.surf, color: T.ink, font: `13px ${SANS}`, padding: 16 }}>
        {body}
      </div>
    </Ctx.Provider>
  )
}
