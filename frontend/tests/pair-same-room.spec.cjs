// Browser gate: pairing two browsers that are ALREADY in the same room (the
// same network, the common home case) must never abort.
//
// The defect this pins: the claimer's pair-matched handler leaves and re-joins
// the room it is already in, and the creator's peer-left handler failed the
// running ceremony 2 ms later (relay: web:pake-failed why=peer-left), in 3 of
// 4 runs. The creator now tolerates a prompt rejoin of the same peer. (The
// claimer keeps re-joining: a CLI creator recognizes its claimer by that join.)
// pair-same-room-mutants.sh shows the gate fails with the fix reverted.
//
// The second defect, in the same flow: a confirmation is bound to the link it
// was made on (its DTLS fingerprints), and the claimer's rejoin replaces that
// link. When the claimer fed the ceremony between its claim and pair-matched,
// the creator answered with a confirmation made for the OLD link, which
// reached the claimer after it moved to the new one, failed to verify there,
// and read as "That code didn't match" (CI: 1 in 40 webkit fragment runs; on
// a real network the window is one relay round trip). Both sides now remember
// recently closed links and ignore a confirmation that verifies against one
// of them. The fragment-slow path makes that interleaving the common case.
//
// Each run: fresh contexts A and B at "/" (one auto room, one IP), A creates a
// code, B enters it in "Remember a device" mode right away. Two entry paths:
//   typed     B types the code into the box
//   fragment  B opens /#CODE (a shared code link) and connects
//   fragment-slow  as fragment, with relay latency on the two frames whose
//            timing decides that race: pair-matched (to B) and every relayed
//            pake-confirm (to either side) arrive PSR_SLOW_MS late
// A run passes only when BOTH sides reach the Remember banner and neither
// side ever showed a pairing failure. Any failure fails the gate.
//
//   PSR_RUNS=10 PSR_ENGINES=chromium,webkit node frontend/tests/pair-same-room.spec.cjs

const { spawn, spawnSync } = require('child_process');
const { startTurn, turnEnv, stopTurn } = require('./lib/turn.cjs');
const http = require('http');
const fs = require('fs');
const path = require('path');

const playwright = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));
const { chromium, webkit } = playwright;

const ROOT = path.resolve(__dirname, '..', '..');
const BACKEND = path.join(ROOT, 'backend');
const DIST = path.join(ROOT, 'frontend', 'dist');
const PY = process.env.TUNLION_TEST_VENV
  || (fs.existsSync(path.join(ROOT, '.venv', 'bin', 'python')) ? path.join(ROOT, '.venv', 'bin', 'python') : 'python3');
const PORT = Number(process.env.PSR_PORT || 8303);
const BASE = `http://127.0.0.1:${PORT}`;
const RUNS = Number(process.env.PSR_RUNS || 10);
const SLOW_MS = Number(process.env.PSR_SLOW_MS || 500);

let backend = null;
const LOG = path.join(require('os').tmpdir(), `same-room-relay-${PORT}-${process.pid}.log`);
fs.mkdirSync(path.dirname(LOG), { recursive: true });
function fail(msg) { console.error('[same-room] FAIL:', msg); cleanup(); process.exit(1); }
function ok(msg) { console.log('[same-room] OK:', msg); }
function note(msg) { console.log('[same-room]', msg); }
function cleanup() { try { backend && backend.kill('SIGKILL'); } catch {} stopTurn(); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startBackend() {
  backend = spawn(PY, ['app.py'], {
    cwd: BACKEND,
    env: {
      // eventlet, as in prod: the threading dev server stops serving after a
      // few dozen browser sessions, and this gate opens 80.
      ...process.env, PORT: String(PORT), FIL_ASYNC_MODE: 'eventlet', FIL_SELF_MONKEYPATCH: '1',
      FIL_CLAIM_LIMIT: '1000000', FIL_PING_TIMEOUT: '120', FIL_PING_INTERVAL: '25',
      FIL_SECRET: 'same-room-test-secret',
      ...turnEnv(),
    },
    // To a file, not a pipe: the parent blocks in spawnSync while the
    // engine children run, and a full pipe would stall the relay.
    stdio: ['ignore', fs.openSync(LOG, 'w'), fs.openSync(LOG, 'a')],
  });
}
const relayLog = () => { try { return fs.readFileSync(LOG, 'utf8'); } catch { return ''; } };

async function waitHealth(timeoutMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const up = await new Promise((res) => {
      const req = http.get(`${BASE}/api/health`, (r) => { r.resume(); res(r.statusCode === 200); });
      req.on('error', () => res(false));
      req.setTimeout(1000, () => { req.destroy(); res(false); });
    });
    if (up) return true;
    await sleep(300);
  }
  return false;
}

// The slow path holds back, in the page, the Socket.IO frames whose timing
// decides the race: the claimer's pair-matched and every relayed pake-confirm.
// Everything else is delivered at once, and the page's socket is otherwise
// the real one.
function slowSocket(ms) {
  const Native = window.WebSocket;
  const held = (d) => typeof d === 'string'
    && (d.startsWith('42["pair-matched"') || (d.startsWith('42["signal"') && d.includes('"pake-confirm"')));
  class SlowWebSocket extends Native {
    set onmessage(fn) {
      super.onmessage = typeof fn !== 'function' ? fn
        : (ev) => (held(ev.data) ? setTimeout(() => fn.call(this, ev), ms) : fn.call(this, ev));
    }
    get onmessage() { return super.onmessage; }
  }
  window.WebSocket = SlowWebSocket;
}

async function device(browser, name, slow = false) {
  const ctx = await browser.newContext({ viewport: { width: 1200, height: 900 }, serviceWorkers: 'block' });
  if (slow) await ctx.addInitScript(slowSocket, SLOW_MS);
  await ctx.addInitScript((n) => {
    try { if (!localStorage.getItem('tunlion.deviceName')) localStorage.setItem('tunlion.deviceName', n) } catch {}
    try { localStorage.setItem('tunlionLog', 'debug') } catch {}
  }, name);
  const page = await ctx.newPage();
  const logs = [];
  page.on('console', (m) => logs.push(`${Date.now()} ${m.type()} ${m.text()}`));
  return { ctx, page, logs, name };
}

// A pairing failure this side showed (the CodeBox alert or the status line).
async function pairError(page) {
  return page.evaluate(() => {
    const e = document.querySelector('[data-testid="pair-error"]');
    if (e && e.textContent.trim()) return e.textContent.trim();
    const t = document.body.innerText;
    const m = /(the other device ended the pairing[^\n]*|pairing refused[^\n]*|the other device did not finish pairing[^\n]*)/.exec(t);
    return m ? m[1] : null;
  });
}

async function oneRun(browser, engine, mode, i) {
  const slow = mode === 'fragment-slow';
  const A = await device(browser, "Alice's iPad", slow);
  const B = await device(browser, 'Robin Laptop', slow);
  const tag = `[${engine} ${mode} #${i}]`;
  try {
    await A.page.goto(`${BASE}/`, { waitUntil: 'domcontentloaded' });
    // In typed mode B is already in the room when the code exists (the
    // person has the page open). In fragment mode B opens the link fresh.
    if (mode === 'typed') await B.page.goto(`${BASE}/`, { waitUntil: 'domcontentloaded' });
    await A.page.getByTestId('create-code').click();
    const codeEl = A.page.getByTestId('room-code');
    await codeEl.waitFor({ timeout: 40000 });
    const code = (await codeEl.innerText()).trim();
    if (mode === 'typed') {
      // Wait until B sees A in the room: the same-room precondition.
      await B.page.locator('[data-testid="peer-tile"]').first().waitFor({ timeout: 30000 });
      await B.page.getByRole('radio', { name: 'Remember a device' }).first().click();
      await B.page.locator('#tl-code-w').fill(code);
    } else {
      await B.page.goto(`${BASE}/#${code.toLowerCase()}`, { waitUntil: 'domcontentloaded' });
      await B.page.getByRole('radio', { name: 'Remember a device' }).first().click();
      const v = await B.page.locator('#tl-code-w').inputValue();
      if (v.toUpperCase() !== code.toUpperCase()) throw new Error(`fragment did not prefill the code (box: ${JSON.stringify(v)})`);
    }
    await B.page.getByTestId('code-connect').first().click();

    const t0 = Date.now();
    const got = { A: false, B: false };
    while (Date.now() - t0 < 45000) {
      for (const d of [['A', A], ['B', B]]) {
        const err = await pairError(d[1].page);
        if (err) throw new Error(`${d[0]} showed a pairing failure: ${err}`);
        if (!got[d[0]] && (await d[1].page.getByRole('region', { name: 'Remember this device?' }).count()) > 0) got[d[0]] = true;
      }
      if (got.A && got.B) break;
      await sleep(150);
    }
    if (!got.A || !got.B) throw new Error(`no Remember banner within 45 s (A=${got.A} B=${got.B})`);
    // Hold a moment: a late peer-left must not turn a success into a failure.
    await sleep(1500);
    for (const d of [['A', A], ['B', B]]) {
      const err = await pairError(d[1].page);
      if (err) throw new Error(`${d[0]} showed a pairing failure after pairing: ${err}`);
    }
    note(`${tag} paired in ${Date.now() - t0} ms`);
    return null;
  } catch (e) {
    const tail = (d) => d.logs.slice(-25).join('\n');
    return `${tag} ${e.message}\nA:\n${tail(A)}\nB:\n${tail(B)}`;
  } finally {
    await A.ctx.close().catch(() => {});
    await B.ctx.close().catch(() => {});
  }
}

async function runEngine(engine) {
  const browser = engine === 'webkit' ? await webkit.launch({ headless: true }) : await chromium.launch({ headless: true });
  const failures = [];
  try {
    for (const mode of (process.env.PSR_MODES || 'typed,fragment,fragment-slow').split(',')) {
      for (let i = 1; i <= RUNS; i++) {
        const f = await oneRun(browser, engine, mode, i);
        if (f) { console.log('[same-room] RUN FAILED:', f); failures.push(f.split('\n')[0]); }
      }
    }
  } finally {
    await browser.close();
  }
  return failures;
}

(async () => {
  if (!fs.existsSync(path.join(DIST, 'index.html'))) fail('frontend/dist not built: VITE_TUNLION_API= npm run build');
  if (process.env.PSR_CHILD) {
    const failures = await runEngine(process.env.PSR_CHILD);
    if (failures.length) { console.error(`[same-room] ${process.env.PSR_CHILD}: ${failures.length} failed run(s):\n` + failures.join('\n')); process.exit(1); }
    console.log(`[same-room] ${process.env.PSR_CHILD} PASSED`);
    process.exit(0);
  }
  // A stale relay left on this port would serve the gate instead of ours.
  if (await waitHealth(1000)) fail(`port ${PORT} already serves a relay; stop it or set PSR_PORT`);
  startTurn(fail);
  startBackend();
  if (!(await waitHealth(30000))) fail('backend never healthy:\n' + relayLog().slice(-2000));
  ok('relay up');
  let bad = 0;
  for (const engine of (process.env.PSR_ENGINES || 'chromium,webkit').split(',').map((s) => s.trim())) {
    const r = spawnSync(process.execPath, [__filename], { env: { ...process.env, PSR_CHILD: engine }, stdio: 'inherit', timeout: 30 * 60 * 1000 });
    if (r.status !== 0) bad++;
  }
  const relayFails = relayLog().split('\n').filter((l) => /pake-failed/.test(l));
  if (relayFails.length) console.log('[same-room] relay saw:\n' + relayFails.slice(-20).join('\n'));
  if (bad) fail(`${bad} engine(s) had failed runs`);
  if (relayFails.length) fail(`relay logged ${relayFails.length} pake-failed event(s)`);
  cleanup();
  ok(`ALL RUNS PASSED (${RUNS} per mode, per engine)`);
  process.exit(0);
})().catch((e) => fail(String(e && e.stack || e)));
