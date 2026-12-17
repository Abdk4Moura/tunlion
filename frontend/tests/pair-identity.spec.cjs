// Browser gate: a remembered device's identity is its pairing SECRET, never
// its name, against the REAL built app and the real Flask relay. Chromium and
// WebKit (iPad).
//
//   A = "Alice's iPad"   already remembers a DIFFERENT, offline device that
//                        is also called "Robin Laptop"
//   B = "Robin Laptop"   pairs with A by code ("Remember a device")
//
// Checks, in order:
//   1. A's Remember banner suggests "Robin Laptop 2", never the taken name.
//   2. A remembers first, B has not answered yet: A's row for B reads ONLINE
//      with the quiet "not remembered on their side" note (it used to read
//      offline: the live peer was matched by name and only via the channel).
//   3. A still holds BOTH "Robin Laptop" secrets (the old one was deleted).
//   4. B remembers: the note clears, the row stays online.
//   5. On A, renaming "Robin Laptop 2" onto "Robin Laptop" is refused with a
//      clear message and storage is unchanged.
//   6. On A, renaming the old device away and then B's row to "Robin Laptop"
//      works, and B's row stays online under the new name.
//   7. No secret ever reaches the DOM.
//
//   node frontend/tests/pair-identity.spec.cjs   (dist built same-origin)

const { spawn, spawnSync } = require('child_process');
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

const playwright = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));
const { chromium, webkit, devices } = playwright;

const ROOT = path.resolve(__dirname, '..', '..');
const BACKEND = path.join(ROOT, 'backend');
const DIST = path.join(ROOT, 'frontend', 'dist');
const PY = process.env.TUNLION_TEST_VENV
  || (fs.existsSync(path.join(ROOT, '.venv', 'bin', 'python')) ? path.join(ROOT, '.venv', 'bin', 'python') : 'python3');
const PORT = Number(process.env.PID_PORT || 8305);
const BASE = `http://127.0.0.1:${PORT}`;
const KEY = 'filament-known-devices';

let backend = null;
let backendLog = '';
// A TURN relay on loopback (PID_TURN=1), as the relay upgrade gate runs one.
// Without it two pages on one machine have only host candidates, and WebKit
// hides those behind mDNS names it may not resolve: whether the pairing links
// would then be decided by the runner's multicast, not by the product. With it
// the link that never connects direct escalates to the relay (useTunlion's
// stuck ladder), and chromium still pairs over the direct path first.
const TURN_PORT = Number(process.env.PID_TURN_PORT || 3490);
const TURN_SECRET = 'pair-identity-turn-secret';
let turn = null;
function fail(msg) { console.error('[pair-identity] FAIL:', msg); cleanup(); process.exit(1); }
function ok(msg) { console.log('[pair-identity] OK:', msg); }
function cleanup() {
  try { backend && backend.kill('SIGKILL'); } catch {}
  try { turn && turn.kill('SIGKILL'); } catch {}
}
function startTurn() {
  if (process.env.PID_TURN !== '1') return;
  turn = spawn('turnserver', [
    '-n', '--no-tls', '--no-dtls', '--no-cli', '--listening-ip=127.0.0.1', '--relay-ip=127.0.0.1',
    `--listening-port=${TURN_PORT}`, '--min-port=49300', '--max-port=49400', '--realm=tunlion.sim',
    '--lt-cred-mech', '--fingerprint', '--allow-loopback-peers', `--static-auth-secret=${TURN_SECRET}`,
  ], { stdio: 'ignore' });
  turn.on('error', (e) => fail(`turnserver did not start: ${e.message} (install coturn, or unset PID_TURN)`));
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startBackend() {
  backend = spawn(PY, ['app.py'], {
    cwd: BACKEND,
    env: {
      ...process.env, PORT: String(PORT), FIL_ASYNC_MODE: 'threading',
      FIL_CLAIM_LIMIT: '1000000', FIL_PING_TIMEOUT: '120', FIL_PING_INTERVAL: '25',
      FIL_SECRET: 'pair-identity-test-secret',
      ...(process.env.PID_TURN === '1' ? {
        FIL_TURN_HOST: `turn:127.0.0.1:${TURN_PORT}?transport=udp`, FIL_TURN_SECRET: TURN_SECRET, FIL_TURN_TTL: '3600',
      } : {}),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  backend.stdout.on('data', (d) => { backendLog += d; });
  backend.stderr.on('data', (d) => { backendLog += d; });
}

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

async function waitFor(fn, timeoutMs, label) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    if (await fn()) return true;
    await sleep(250);
  }
  throw new Error(`timed out waiting for ${label}`);
}

const exactText = (name) => new RegExp('^' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$');
const row = (page, name) => page.locator('[data-testid="device-row"]', { has: page.locator('b', { hasText: exactText(name) }) });
const stored = (page) => page.evaluate((k) => JSON.parse(localStorage.getItem(k) || '[]'), KEY);
const gotoTab = (page, tab) => page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name: new RegExp('^' + tab) }).click();
const rowState = async (page, name) => {
  const r = row(page, name);
  if ((await r.count()) !== 1) return null;
  return { label: await r.getAttribute('aria-label'), note: (await r.getByTestId('one-sided-note').count()) > 0 };
};

// Phase timing: the app's own connection telemetry (the beacons it sends to
// /api/telemetry: peer status transitions, PAKE steps, the remember offer)
// merged with the marks this script takes. Printed on pass and on fail, so a
// slow engine shows WHICH phase was slow, not only that the wait ran out.
const timeline = [];
const mark = (who, ev, extra = '') => timeline.push({ t: Date.now(), who, ev, extra });
async function dumpTimeline(pages, tag) {
  for (const [, p] of pages) {
    // The app flushes its queue on a visibility change: wait for that flush
    // to finish (its telemetry request), not for a fixed time.
    const flushed = p.waitForEvent('requestfinished', {
      predicate: (r) => r.url().includes('/api/telemetry'), timeout: 5000,
    }).catch(() => null);
    try { await p.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); } catch {}
    await flushed;
  }
  const t0 = timeline.length ? Math.min(...timeline.map((e) => e.t)) : 0;
  console.log(`[pair-identity][timing] ${tag}`);
  for (const e of [...timeline].sort((a, b) => a.t - b.t)) {
    console.log(`[pair-identity][timing]   +${String(e.t - t0).padStart(6)}ms ${e.who.padEnd(4)} ${e.ev}${e.extra ? ' ' + e.extra : ''}`);
  }
}
const KEEP_EVENTS = /^(session-open|pair-create-click|peer-status|pake-|pair-keep|pair-claim)/;

async function device(browser, ctxOpts, name, route, seedRecords) {
  const ctx = await browser.newContext({ ...ctxOpts, serviceWorkers: 'block' });
  await ctx.route('**/api/telemetry', async (r) => {
    try {
      for (const e of JSON.parse(r.request().postData() || '[]')) {
        if (KEEP_EVENTS.test(e.ev)) {
          const { ev, t, s, n, ...rest } = e;
          mark(name === "Alice's iPad" ? 'A' : 'B', ev, JSON.stringify(rest).replace(/^{}$/, ''));
          timeline[timeline.length - 1].t = t;
        }
      }
    } catch {}
    await r.continue();
  });
  await ctx.addInitScript(([n, key, recs]) => {
    try { if (!localStorage.getItem('tunlion.deviceName')) localStorage.setItem('tunlion.deviceName', n) } catch {}
    try { if (recs && !localStorage.getItem(key)) localStorage.setItem(key, JSON.stringify(recs)) } catch {}
  }, [name, KEY, seedRecords || null]);
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.log(`[${name} page-error]`, String(e).slice(0, 300)));
  // What this page's signalling connection carried, for the phase timeline: the
  // socket.io event names and the peer-less shape of each frame, never a payload.
  const who = name === "Alice's iPad" ? 'A' : 'B';
  const frameEvent = (payload) => {
    const text = typeof payload === 'string' ? payload : String(payload);
    const m = /^(\d+)(?:\/[^,]*,)?(\[.*)$/s.exec(text);
    if (!m) return text.slice(0, 8);
    try {
      const arr = JSON.parse(m[2]);
      const data = arr[1] && typeof arr[1] === 'object' && arr[1].data;
      const inner = data && data.type;
      // A candidate's kind and whether its address is an mDNS name or an IP,
      // never the address itself.
      let cand = '';
      const line = data && data.candidate && (data.candidate.candidate || '');
      if (line) {
        const f = line.split(' ');
        const typ = (line.match(/ typ (\w+)/) || [])[1] || '?';
        const addr = f[4] || '';
        cand = ` ${f[2] || '?'} ${typ} ${/\.local$/.test(addr) ? 'mdns' : addr.includes(':') ? 'ip6' : 'ip4'}`;
      }
      return `${arr[0]}${inner ? ':' + inner : ''}${cand}`;
    } catch { return text.slice(0, 24); }
  };
  page.on('websocket', (ws) => {
    mark(who, 'ws open', new URL(ws.url()).pathname);
    ws.on('framesent', (f) => mark(who, 'ws sent', frameEvent(f.payload)));
    ws.on('framereceived', (f) => mark(who, 'ws recv', frameEvent(f.payload)));
    ws.on('close', () => mark(who, 'ws closed'));
  });
  page.on('requestfailed', (r) => { if (!r.url().includes('/api/telemetry')) mark(who, 'request failed', `${r.url().replace(/^https?:\/\/[^/]+/, '').slice(0, 60)} ${r.failure() && r.failure().errorText}`); });
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') mark(who, `console ${m.type()}`, m.text().slice(0, 140)); });
  await page.goto(`${BASE}${route}`, { waitUntil: 'domcontentloaded' });
  return { ctx, page };
}

async function runEngine(engine, browser, ctxOpts) {
  const tag = `[${engine}]`;
  const narrow = (ctxOpts.viewport && ctxOpts.viewport.width < 720);
  const oldLaptop = crypto.randomBytes(32).toString('hex');
  const A = await device(browser, ctxOpts, "Alice's iPad", '/', [{ name: 'Robin Laptop', secret: oldLaptop, addedAt: 1000 }]);
  const B = await device(browser, ctxOpts, 'Robin Laptop', '/rooms/pid-' + engine + '-' + Date.now());
  const codeInputSel = narrow ? '#tl-code-n' : '#tl-code-w';

  mark('node', 'A create-code click');
  await A.page.getByTestId('create-code').click();
  const codeEl = A.page.getByTestId('room-code');
  await codeEl.waitFor({ timeout: 40000 });
  const code = (await codeEl.innerText()).trim();
  mark('node', 'A code shown');
  await B.page.getByRole('radio', { name: 'Remember a device' }).first().click();
  await B.page.locator(codeInputSel).fill(code);
  await B.page.getByTestId('code-connect').first().click();
  mark('node', 'B code-connect click');

  const banner = (p) => p.getByRole('region', { name: 'Remember this device?' }).first();
  try {
    await banner(A.page).waitFor({ timeout: 45000 });
    mark('node', 'A banner shown');
    await banner(B.page).waitFor({ timeout: 45000 });
    mark('node', 'B banner shown');
  } catch (e) {
    mark('node', 'banner wait failed', String(e.message).split('\n')[0]);
    await dumpTimeline([['A', A.page], ['B', B.page]], `${tag} FAILED waiting for the remember banner`);
    throw e;
  }
  await dumpTimeline([['A', A.page], ['B', B.page]], `${tag} remember banner phases`);
  const suggested = await banner(A.page).locator('input').inputValue();
  if (suggested !== 'Robin Laptop 2') fail(`${tag} A's banner suggests ${JSON.stringify(suggested)} (a different device already has "Robin Laptop")`);
  ok(`${tag} the new pairing suggests "Robin Laptop 2", not the taken name`);

  // 2. One-sided: A remembers, B has not answered.
  await banner(A.page).getByRole('button', { name: 'Remember' }).click();
  await gotoTab(A.page, 'Devices');
  await waitFor(async () => {
    const s = await rowState(A.page, 'Robin Laptop 2');
    return s && /, online$/.test(s.label) && s.note;
  }, 20000, 'A: "Robin Laptop 2" online with the one-sided note').catch(async (e) => fail(`${tag} ${e.message}; got ${JSON.stringify(await rowState(A.page, 'Robin Laptop 2'))}`));
  // and it STAYS online while B has not answered
  for (let i = 0; i < 12; i++) {
    const s = await rowState(A.page, 'Robin Laptop 2');
    if (!s || !/, online$/.test(s.label)) fail(`${tag} one-sided row went offline: ${JSON.stringify(s)}`);
    await sleep(500);
  }
  const old = await rowState(A.page, 'Robin Laptop');
  if (!old || !/, offline$/.test(old.label)) fail(`${tag} the other "Robin Laptop" device row is missing or not offline: ${JSON.stringify(old)}`);
  ok(`${tag} one-sided: the row reads online with "not remembered on their side"; the other device is its own offline row`);

  // 3. Both secrets kept.
  const sA = await stored(A.page);
  if (!sA.some((d) => d.secret === oldLaptop && d.name === 'Robin Laptop')) fail(`${tag} the old "Robin Laptop" record was lost: ${JSON.stringify(sA.map((d) => d.name))}`);
  if (sA.length !== 2) fail(`${tag} A should hold 2 records, holds ${sA.length}`);
  ok(`${tag} A holds both devices' secrets`);

  // 4. B remembers: mutual, the note clears.
  await banner(B.page).getByRole('button', { name: 'Remember' }).click();
  await waitFor(async () => {
    const s = await rowState(A.page, 'Robin Laptop 2');
    return s && /, online$/.test(s.label) && !s.note;
  }, 30000, 'A: note clears once B remembers').catch(async (e) => fail(`${tag} ${e.message}; got ${JSON.stringify(await rowState(A.page, 'Robin Laptop 2'))}`));
  await gotoTab(B.page, 'Devices');
  await waitFor(async () => {
    const s = await rowState(B.page, "Alice's iPad");
    return s && /, online$/.test(s.label) && !s.note;
  }, 30000, "B: Alice's iPad online").catch((e) => fail(`${tag} ${e.message}`));
  ok(`${tag} once both remember, both rows are online and the note is gone`);

  // 5. Rename onto a taken name: refused.
  const renameTo = async (page, from, to) => {
    await row(page, from).click();
    const sheet = page.getByRole('dialog');
    await sheet.waitFor({ timeout: 5000 });
    await sheet.getByText('Rename', { exact: true }).click();
    const inp = page.getByLabel('device name', { exact: true });
    await inp.fill(to);
    await inp.press('Enter');
    await sleep(400);
    const refused = (await page.getByTestId('rename-error').count()) > 0 ? await page.getByTestId('rename-error').innerText() : null;
    if (refused) await inp.press('Escape');
    await page.keyboard.press('Escape');
    await waitFor(async () => (await page.getByRole('dialog').count()) === 0, 5000, 'sheet closed');
    return refused;
  };
  const before = JSON.stringify(await stored(A.page));
  const refused = await renameTo(A.page, 'Robin Laptop 2', 'Robin Laptop');
  if (!refused || !/already called "Robin Laptop"/.test(refused)) fail(`${tag} rename onto a taken name was not refused clearly: ${JSON.stringify(refused)}`);
  if (JSON.stringify(await stored(A.page)) !== before) fail(`${tag} a refused rename changed storage`);
  ok(`${tag} rename onto a taken name refused: "${refused}"`);

  // 6. Free the name, then take it.
  if (await renameTo(A.page, 'Robin Laptop', 'Old Laptop')) fail(`${tag} renaming the old device to a free name was refused`);
  if (await renameTo(A.page, 'Robin Laptop 2', 'Robin Laptop')) fail(`${tag} renaming onto the freed name was refused`);
  await waitFor(async () => {
    const s = await rowState(A.page, 'Robin Laptop');
    return s && /, online$/.test(s.label);
  }, 15000, 'renamed row online').catch((e) => fail(`${tag} ${e.message}`));
  const oldRow = await rowState(A.page, 'Old Laptop');
  if (!oldRow || !/, offline$/.test(oldRow.label)) fail(`${tag} the old device row after rename: ${JSON.stringify(oldRow)}`);
  const sA2 = await stored(A.page);
  if (sA2.length !== 2 || !sA2.some((d) => d.secret === oldLaptop && d.name === 'Old Laptop')) fail(`${tag} storage after renames: ${JSON.stringify(sA2.map((d) => d.name))}`);
  ok(`${tag} renames by record: the live device is "Robin Laptop" and online, the old one "Old Laptop" offline`);

  // 7. No secret in either DOM.
  for (const [p, l] of [[A.page, 'A'], [B.page, 'B']]) {
    const html = await p.locator('body').innerHTML();
    for (const d of await stored(p)) if (html.includes(d.secret)) fail(`${tag} ${l}: a secret leaked into the DOM`);
  }
  ok(`${tag} no secret in the DOM`);
  await A.ctx.close();
  await B.ctx.close();
}

const IPAD = devices['iPad (gen 7)'] || {
  viewport: { width: 810, height: 1080 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2,
  userAgent: 'Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
};

(async () => {
  if (!fs.existsSync(path.join(DIST, 'index.html'))) fail('frontend/dist not built: VITE_TUNLION_API= npm run build');
  if (process.env.PID_CHILD) {
    const engine = process.env.PID_CHILD;
    const b = engine === 'chromium' ? await chromium.launch({ headless: true }) : await webkit.launch({ headless: true });
    try { await runEngine(engine, b, engine === 'chromium' ? { viewport: { width: 1200, height: 900 } } : { ...IPAD }); }
    finally { await b.close(); }
    console.log(`[pair-identity] ${engine} PASSED`);
    process.exit(0);
  }
  startTurn();
  startBackend();
  if (!(await waitHealth(30000))) fail('backend never healthy:\n' + backendLog.slice(-2000));
  for (const engine of (process.env.PID_ENGINES || 'chromium,webkit-ipad').split(',').map((s) => s.trim())) {
    const r = spawnSync(process.execPath, [__filename], { env: { ...process.env, PID_CHILD: engine }, stdio: 'inherit', timeout: 9 * 60 * 1000 });
    if (r.status !== 0) fail(`${engine} child exited with ${r.status === null ? `signal ${r.signal}` : `code ${r.status}`}`);
  }
  cleanup();
  console.log('[pair-identity] ALL CHECKS PASSED');
  process.exit(0);
})().catch((e) => fail(String(e && e.stack || e)));
