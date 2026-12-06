// Temporary access redeemed by code, end to end: the REAL built app in
// Chromium, the real Flask relay and a real `tunlion add` host in a pty.
//
// The launch line: on the host `tunlion add --allow shell --expires 10m`, in
// any browser the code, and the guest has a shell until the time limit.
//
// Allowed arms (each proven one layer down: a file the host's shell wrote):
//   A1  desktop (1280x800), fresh visit, the default "Receive a file" box:
//       review shows the shell and the time left, Accept, Open shell, a
//       command runs on the host
//   A2  phone (390x844), "Remember a device" box, `add guest --allow shell`:
//       the same, and the host labels the guest
//   A3  the time limit: a command runs before it (control), the session
//       ends at it on both sides, and nothing runs after it
//   C1  a CLI guest: `tunlion join <code>` in a pty reviews the same scope,
//       accepts, opens the shared terminal and runs a command on the host
//   R1  the host runs as root at a terminal (a VPS's usual login), via
//       passwordless sudo with its own HOME, in a pty; skipped where sudo is
//       not available. The host's review and the guest's card both say
//       "as root" before Accept, and after Accept the shell runs as root
//       (the marker file is owned by uid 0).
//   N1  a non-root host at a terminal never signs "as root": A1's host
//       review and guest card name the owner's account, never root (the
//       wiring of the terminal gate into what `add` signs; always runs)
//   E1  the code entered before the page's signalling is ready: /api/config
//       is held 4 s and the code is submitted at once. The box says it is
//       connecting, the claim is sent exactly once after the channel opens,
//       and the review (Accept) appears. Before the fix the claim was a
//       silent no-op and the page sat on "Checking the code" (1 in 3 live).
//   E2  the page's first /api/config fails: the code box says the server
//       could not be reached and the code was not used; "Try again" sets the
//       connection up again and the same code reaches the review, claimed once.
// Denied arms:
//   D1  a picker-made code that shares only a port: the review shows no
//       shell, no Open shell button, and a raw shell open sent past the UI is
//       refused by the host's engine (the same frame opens a shell under A1,
//       the control)
//   D2  `add --allow transfer --expires 10m`: refused as usage (exit 2),
//       nothing minted
//   R2  the same root `add --allow shell` without a terminal (a service or
//       script): refused as usage (exit 2) before any code, saying why
//
//   TUNLION_BIN=... node frontend/tests/temporary-access.spec.cjs
//   TA_OUT=<dir> keeps screenshots, logs and results.json there.
//   TA_ONLY=E1,E2 (comma-separated arm names) runs only those arms: browser-gates
//   runs E1 and E2 on every frontend change against the published CLI, which has no
//   test hooks (A3) and no root (R1, R2).

const { spawn, spawnSync } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const playwright = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));
const { chromium } = playwright;

const ROOT = path.resolve(__dirname, '..', '..');
const BACKEND = path.join(ROOT, 'backend');
const PY = process.env.TUNLION_TEST_VENV || 'python3';
const BIN = process.env.TUNLION_BIN || 'tunlion';
const PORT = Number(process.env.TA_PORT || 8311);
const BASE = `http://127.0.0.1:${PORT}`;
const W = fs.mkdtempSync(path.join(os.tmpdir(), 'ta-'));
const OUT = process.env.TA_OUT || path.join(W, 'out');
fs.mkdirSync(OUT, { recursive: true });
const PROOF = path.join(W, 'proof');
fs.mkdirSync(PROOF, { recursive: true });
const CLI_ENV = { ...process.env, HOME: path.join(W, 'home'), TUNLION_CONFIG_DIR: path.join(W, 'cfg') };
delete CLI_ENV.TUNLION_NONINTERACTIVE;
fs.mkdirSync(CLI_ENV.HOME, { recursive: true });

const procs = [];
const results = [];
const allLogs = [];
let lastPage = null;
const note = (m) => console.log('[ta]', m);
const ONLY = (process.env.TA_ONLY || '').split(',').map((x) => x.trim()).filter(Boolean);
const want = (arm) => !ONLY.length || ONLY.includes(arm);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const readOr = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
function record(arm, pass, detail) {
  results.push({ arm, pass, detail });
  console.log(`[ta] ${pass ? 'PASS' : 'FAIL'} ${arm}: ${detail}`);
}
function finish(code) {
  fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify({ bin: BIN, results }, null, 1));
  for (const f of fs.readdirSync(W).filter((x) => x.startsWith('add-') || x === 'backend.log')) { try { fs.copyFileSync(path.join(W, f), path.join(OUT, f)); } catch {} }
  try { fs.writeFileSync(path.join(OUT, 'tab-console.log'), allLogs.join('\n')); } catch {}
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(code);
}
async function fail(m) {
  record('fatal', false, m);
  try { if (lastPage) { await lastPage.screenshot({ path: path.join(OUT, 'fatal.png') }); fs.writeFileSync(path.join(OUT, 'fatal-page.txt'), await lastPage.evaluate(() => document.body.innerText)); } } catch {}
  finish(1);
}
async function waitFor(fn, ms, step = 300) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const v = await fn();
    if (v) return v;
    await sleep(step);
  }
  return null;
}
async function waitHealth(ms) {
  return waitFor(() => new Promise((res) => {
    const q = http.get(`${BASE}/api/health`, (r) => { r.resume(); res(r.statusCode === 200); });
    q.on('error', () => res(false));
    q.setTimeout(1000, () => { q.destroy(); res(false); });
  }), ms, 300);
}

// A host `tunlion add ...` in a pty, driven by PTY_STEPS (nothing else typed).
let addN = 0;
async function startAdd(args, steps = [], extraEnv = {}) {
  const n = ++addN;
  const log = path.join(W, `add-${n}.log`);
  const codeFile = path.join(W, `code-${n}`);
  const p = spawn(PY, [path.join(__dirname, 'ptydrive.py'), log, codeFile, '--', BIN, '--server', BASE, 'add', ...args],
    { env: { ...CLI_ENV, ...extraEnv, PTY_STEPS: JSON.stringify(steps) }, stdio: 'ignore' });
  procs.push(p);
  let exit = null;
  p.on('exit', (c) => { exit = c; });
  const code = await waitFor(() => readOr(codeFile).trim(), 30000, 200);
  if (!code) await fail(`add #${n} printed no code\n` + readOr(log).slice(-1500));
  note(`add #${n} ${args.join(' ')} -> code ${code}`);
  return {
    code,
    log: () => readOr(log).replace(/\r/g, ''),
    exited: () => exit,
    done: async (ms = 60000) => { await waitFor(() => exit !== null, ms, 200); return exit; },
    kill: () => { try { p.kill('SIGTERM'); } catch {} },
  };
}

async function openPage(browser, viewport, mobile, before) {
  const ctx = await browser.newContext({ viewport, isMobile: !!mobile, hasTouch: !!mobile });
  await ctx.addInitScript(() => { try { localStorage.setItem('tunlionLog', 'debug') } catch {} });
  if (before) await before(ctx);
  const page = await ctx.newPage();
  lastPage = page;
  page.on('console', (m) => allLogs.push(`${Date.now()} ${m.type()} ${m.text()}`));
  page.on('pageerror', (e) => allLogs.push(`${Date.now()} pageerror ${e}`));
  await page.goto(`${BASE}/?test=1`, { waitUntil: 'domcontentloaded' });
  return { ctx, page };
}

const card = (page) => page.getByTestId('temporary-access').first();
const phase = async (page) => (await card(page).count()) ? card(page).getAttribute('data-phase') : null;

async function redeem(page, code, { remember = false } = {}) {
  if (remember) await page.getByRole('radio', { name: 'Remember a device' }).first().click();
  const input = page.getByPlaceholder('WORDS-AND-NUMBER').first();
  await input.fill(code);
  await page.getByTestId('code-connect').first().click();
  if (!(await waitFor(async () => (await phase(page)) === 'review', 60000))) await fail(`no review for ${code}: phase ${await phase(page)}`);
  return card(page).innerText();
}

async function accept(page, tag) {
  await page.screenshot({ path: path.join(OUT, `${tag}-review.png`) });
  await page.getByTestId('temporary-accept').click();
  if (!(await waitFor(async () => (await phase(page)) === 'active', 30000))) await fail(`${tag}: not active after Accept (phase ${await phase(page)})`);
  await page.screenshot({ path: path.join(OUT, `${tag}-active.png`) });
}

// Open the shell from the card and run a command that writes a marker on the
// host. Returns whether the marker appeared (the shell really ran there).
let shellN = 0;
async function runInShell(page, tag, { open = true } = {}) {
  const marker = path.join(PROOF, `${tag}-${++shellN}`);
  if (open) {
    await page.getByTestId('temporary-open-shell').click();
    await page.locator('[data-testid="term-host"]').first().waitFor({ timeout: 15000 });
  }
  const rows = page.locator('.xterm-rows').first();
  await waitFor(async () => /[$#%>] *$/m.test(await rows.innerText().catch(() => '')), 15000, 300);
  await page.locator('[data-testid="term-host"]').first().click();
  await page.keyboard.type(`echo ta-$((6*7)) > ${marker}`, { delay: 30 });
  await page.keyboard.press('Enter');
  const ran = await waitFor(() => readOr(marker).trim() === 'ta-42', 10000, 300);
  await page.screenshot({ path: path.join(OUT, `${tag}-shell-${shellN}.png`) });
  return { ran: !!ran, marker };
}

// A raw shell open on the agreement, sent past the UI, and the host's answer.
async function rawShellOpen(page) {
  return page.evaluate(async () => {
    const link = [...window.__tunlionTestLinks.values()].find((l) => l.temporary)
    if (!link) return { err: 'no temporary link' }
    const g = link.temporary
    const s = g.snapshot
    const sid = (0x80000000 | 0x7000) >>> 0
    return new Promise((resolve) => {
      const prevClose = link.onPtyClose
      const prevReady = link.onPtyReady
      link._ptySid = sid
      link.onPtyClose = (r) => { link.onPtyClose = prevClose; link.onPtyReady = prevReady; resolve({ closed: true, err: r?.err || null }) }
      link.onPtyReady = () => { link.onPtyClose = prevClose; link.onPtyReady = prevReady; link._control({ type: 'l2-close', sid }); resolve({ opened: true }) }
      link._control({ type: 'access-open', v: 1, id: s.id, revision: s.revision, sid, kind: 'pty', cols: 80, rows: 24, term: 'xterm-256color' })
      setTimeout(() => resolve({ timeout: true }), 10000)
    })
  });
}

(async () => {
  const back = spawn(PY, [path.join(BACKEND, 'app.py')], {
    cwd: BACKEND, env: { ...process.env, PORT: String(PORT), FIL_ASYNC_MODE: 'eventlet', FIL_SELF_MONKEYPATCH: '1', FIL_CLAIM_LIMIT: '1000000' },
    stdio: ['ignore', fs.openSync(path.join(W, 'backend.log'), 'w'), fs.openSync(path.join(W, 'backend.log'), 'a')],
  });
  procs.push(back);
  if (!(await waitHealth(20000))) await fail('backend did not come up\n' + readOr(path.join(W, 'backend.log')).slice(-1500));
  note(`backend ${BASE}; tunlion ${spawnSync(BIN, ['--version'], { encoding: 'utf8' }).stdout.trim()}`);
  const browser = await chromium.launch({ headless: true });

  // ---- D2: the flag form refuses what temporary access cannot carry.
  if (want('D2')) {
    const r = spawnSync(BIN, ['--server', BASE, 'add', '--allow', 'transfer', '--expires', '10m'], { env: CLI_ENV, encoding: 'utf8', timeout: 30000 });
    const out = (r.stdout || '') + (r.stderr || '');
    record('D2 --allow transfer is refused as usage', r.status === 2 && /only `--allow shell`/.test(out), `exit ${r.status}: ${out.trim().slice(0, 200)}`);
  }

  // ---- E1: the code is in before the signalling channel is.
  if (want('E1')) {
    const host = await startAdd(['--allow', 'shell', '--expires', '10m'], []);
    let configAt = 0;
    const claims = [];
    const { ctx, page } = await openPage(browser, { width: 1280, height: 800 }, false, (c) => c.route('**/api/config', async (route) => {
      await sleep(4000);
      if (!configAt) configAt = Date.now();
      await route.continue();
    }));
    // Every pair-claim the page sends, on either socket.io transport.
    page.on('websocket', (ws) => ws.on('framesent', (f) => { if (String(f.payload).includes('"pair-claim"')) claims.push(Date.now()); }));
    page.on('request', (r) => { if (r.method() === 'POST' && (r.postData() || '').includes('"pair-claim"')) claims.push(Date.now()); });
    const input = page.getByPlaceholder('WORDS-AND-NUMBER').first();
    await input.waitFor({ timeout: 15000 });
    await input.fill(host.code);
    await page.getByTestId('code-connect').first().click();
    const submitAt = Date.now();
    // The box shows it is waiting for the server (the claim is queued).
    const said = (await waitFor(async () => {
      const t = await page.getByTestId('pair-state').first().innerText().catch(() => '');
      return /Connecting/.test(t) ? t : null;
    }, 3000, 50)) || await page.getByTestId('pair-state').first().innerText().catch(() => '');
    const review = await waitFor(async () => (await phase(page)) === 'review', 60000);
    const status = await page.getByTestId('pair-state').first().innerText().catch(() => '');
    const error = await page.getByTestId('pair-error').first().innerText().catch(() => '');
    await page.screenshot({ path: path.join(OUT, 'e1-early-code.png') });
    record('E1 a code entered before signalling is ready reaches the review, claimed once',
      !!review && configAt > submitAt && claims.length === 1 && claims[0] >= configAt && /Connecting/.test(said),
      `submitted ${configAt ? configAt - submitAt : 'n/a'} ms before /api/config answered; review ${!!review}; claims sent ${claims.length}; box said ${JSON.stringify(said)}; now ${JSON.stringify(status || error)}; host claimed ${/Code claimed/.test(host.log())}`);
    await ctx.close();
    host.kill();
    await host.done(15000);
  }

  // ---- E2: the first setup fails; Try again recovers with the same code.
  if (want('E2')) {
    const host = await startAdd(['--allow', 'shell', '--expires', '10m'], []);
    let configs = 0;
    const claims = [];
    const { ctx, page } = await openPage(browser, { width: 390, height: 844 }, true, (c) => c.route('**/api/config', async (route) => {
      configs += 1;
      // Only the first page-load fetch fails; every later one (the retry's
      // setup, TURN refreshes) goes through.
      if (configs === 1) { await sleep(3000); return route.abort('failed'); }
      return route.continue();
    }));
    page.on('websocket', (ws) => ws.on('framesent', (f) => { if (String(f.payload).includes('"pair-claim"')) claims.push(Date.now()); }));
    page.on('request', (r) => { if (r.method() === 'POST' && (r.postData() || '').includes('"pair-claim"')) claims.push(Date.now()); });
    const input = page.getByPlaceholder('WORDS-AND-NUMBER').first();
    await input.waitFor({ timeout: 15000 });
    await input.fill(host.code);
    await page.getByTestId('code-connect').first().click();
    const err = (await waitFor(async () => {
      const t = await page.getByTestId('pair-error').first().innerText().catch(() => '');
      return /reach the server/i.test(t) ? t : null;
    }, 15000, 100)) || '';
    const claimsBefore = claims.length;
    await page.screenshot({ path: path.join(OUT, 'e2-unreached.png') });
    if (err) await page.getByRole('button', { name: 'Try again' }).first().click();
    const review = err ? await waitFor(async () => (await phase(page)) === 'review', 60000) : null;
    await page.screenshot({ path: path.join(OUT, 'e2-retried.png') });
    record('E2 a failed setup says so; Try again recovers and the code is claimed once',
      !!err && claimsBefore === 0 && !!review && claims.length === 1 && configs >= 2,
      `error ${JSON.stringify(err)}; claims before retry ${claimsBefore}; review ${!!review}; claims ${claims.length}; config fetches ${configs}; host claimed ${/Code claimed/.test(host.log())}`);
    await ctx.close();
    host.kill();
    await host.done(15000);
  }

  // ---- A1: desktop, default box, the README line.
  let a1Raw = null;
  if (want('A1')) {
    const host = await startAdd(['--allow', 'shell', '--expires', '10m'], []);
    // N1, the host's half, recorded before any guest connects: the review a
    // non-root host printed above its code names its own account, never root.
    const hostReview = host.log();
    record('N1 host: a non-root host at a terminal never signs as root',
      /Shell on this device, as your account/.test(hostReview) && !/as root/.test(hostReview),
      `host review says root ${/as root/.test(hostReview)}; says your account ${/as your account/.test(hostReview)}`);
    const { ctx, page } = await openPage(browser, { width: 1280, height: 800 });
    const review = await redeem(page, host.code);
    record('N1 card: the guest of a non-root host is never told root',
      /Shell on that device, as its owner's account/.test(review) && !/as root/.test(review),
      `card ${JSON.stringify(review.replace(/\s+/g, ' ').slice(0, 160))}`);
    // 10 minutes counted from the end of the 10-minute claim window.
    const reviewOk = /Shell on that device/.test(review) && /for (19|20) min more \(ends at /.test(review)
      && /claim by \d\d:\d\d .* access ends by \d\d:\d\d at the latest/.test(host.log());
    await accept(page, 'a1-desktop');
    const shell = await runInShell(page, 'a1');
    a1Raw = await rawShellOpen(page);
    record('A1 desktop: review, accept, shell runs on the host', reviewOk && shell.ran,
      `review ${JSON.stringify(review.replace(/\s+/g, ' ').slice(0, 160))}; marker ${shell.ran}; host says ${/Shell on this device/.test(host.log())}`);
    record('A1 control: a raw shell open on a shell scope opens', !!a1Raw.opened, JSON.stringify(a1Raw));
    await page.getByRole('button', { name: /Hide|Back/ }).first().click().catch(() => {});
    await page.keyboard.press('Escape').catch(() => {});
    await ctx.close();
    host.kill();
    await host.done(15000);
  }

  // ---- A2: phone, "Remember a device", a labelled guest.
  if (want('A2')) {
    const host = await startAdd(['guest', '--allow', 'shell', '--expires', '10m'], []);
    const { ctx, page } = await openPage(browser, { width: 390, height: 844 }, true);
    const review = await redeem(page, host.code, { remember: true });
    await accept(page, 'a2-phone');
    const shell = await runInShell(page, 'a2');
    const remembered = await page.evaluate(() => localStorage.getItem('filament-known-devices') || '[]');
    record('A2 phone: remember box, labelled guest, shell runs, nothing remembered',
      /Shell on that device/.test(review) && shell.ran && /Temporary access for guest/.test(host.log()) && JSON.parse(remembered).length === 0,
      `marker ${shell.ran}; label ${/Temporary access for guest/.test(host.log())}; remembered ${remembered}`);
    await ctx.close();
    host.kill();
    await host.done(15000);
  }

  // ---- A3: the time limit ends it on both sides.
  if (want('A3')) {
    // A test-hooks build shortens the claim window (TUNLION_TEST_CLAIM_WINDOW_SECS)
    // so the limit, which counts from its end, is reached in this step.
    const host = await startAdd(['--allow', 'shell', '--expires', '1m'], [], { TUNLION_TEST_CLAIM_WINDOW_SECS: '20' });
    const t0 = Date.now();
    const { ctx, page } = await openPage(browser, { width: 1280, height: 800 });
    await redeem(page, host.code);
    await accept(page, 'a3-expiry');
    const before = await runInShell(page, 'a3');
    const ended = await waitFor(async () => (await phase(page)) === 'ended', 150000, 500);
    const reason = ended ? await page.getByTestId('temporary-access-reason').innerText() : ''
    const at = Math.round((Date.now() - t0) / 1000);
    await page.screenshot({ path: path.join(OUT, 'a3-ended.png') });
    const after = await runInShell(page, 'a3-after', { open: false }).catch(() => ({ ran: false }));
    const hostDone = await host.done(30000);
    record('A3 control: a command runs before the limit', before.ran, `marker ${before.ran}`);
    record('A3 the limit ends it on both sides; nothing runs after', !!ended && /time limit/i.test(reason) && !after.ran && hostDone !== null,
      `ended ${!!ended} after ${at}s, reason ${JSON.stringify(reason)}; after-marker ${after.ran}; host exit ${hostDone}; host tail ${JSON.stringify(host.log().slice(-300))}`);
    await ctx.close();
  }

  // ---- D1: a code that shares only a port, made with the picker.
  if (want('D1')) {
    const host = await startAdd([], [
      ['CONNECT', '3'],
      ['TEMPORARY ACCESS', '2'],
      ['port to share', '3000\r'],
      // The composer shows the selected row only; after a port it selects
      // Create code.
      ['4 Create code', '4'],
    ]);
    const { ctx, page } = await openPage(browser, { width: 1280, height: 800 });
    const review = await redeem(page, host.code);
    await accept(page, 'd1-port-only');
    const button = await page.getByTestId('temporary-open-shell').count();
    const raw = await rawShellOpen(page);
    record('D1 port-only code: no shell offered, a raw shell open is refused by the host',
      /Service 127\.0\.0\.1:3000/.test(review) && !/Shell/.test(review) && button === 0 && !!raw.closed && /access/i.test(raw.err || '') && !!a1Raw?.opened,
      `review ${JSON.stringify(review.replace(/\s+/g, ' ').slice(0, 160))}; button ${button}; raw ${JSON.stringify(raw)}; control ${JSON.stringify(a1Raw)}`);
    await ctx.close();
    host.kill();
    await host.done(15000);
  }

  // ---- C1: a CLI guest redeems the same kind of code.
  if (want('C1')) {
    const host = await startAdd(['--allow', 'shell', '--expires', '10m'], []);
    const marker = path.join(PROOF, 'c1-cli-guest');
    const glog = path.join(W, 'add-join.log');
    const genv = { ...process.env, HOME: path.join(W, 'guest-home'), TUNLION_CONFIG_DIR: path.join(W, 'guest-cfg') };
    delete genv.TUNLION_NONINTERACTIVE;
    fs.mkdirSync(genv.HOME, { recursive: true });
    // Typed once the terminal is attached; the shell reads it when ready
    // (its prompt may arrive after shell-integration escapes, so not waited on).
    const steps = [['Accept', '1'], ['SHELL', '1'], ['Ctrl-\\] detaches', `echo ta-$((6*7)) > ${marker}\r`]];
    const g = spawn(PY, [path.join(__dirname, 'ptydrive.py'), glog, path.join(W, 'join-code'), '--', BIN, '--server', BASE, 'join', host.code],
      { env: { ...genv, PTY_STEPS: JSON.stringify(steps) }, stdio: 'ignore' });
    procs.push(g);
    const ran = await waitFor(() => readOr(marker).trim() === 'ta-42', 60000, 300);
    const glogText = readOr(glog).replace(/\r/g, '');
    record('C1 CLI guest: review, accept, shared terminal runs on the host', !!ran && /Shell on this device|shell/i.test(glogText),
      `marker ${!!ran}; guest tail ${JSON.stringify(glogText.slice(-300))}`);
    try { g.kill('SIGTERM'); } catch {}
    host.kill();
    await host.done(15000);
  }

  // ---- R1 / R2: the host runs as root.
  if (!want('R1') && !want('R2')) {
    // not asked for
  } else if (spawnSync('sudo', ['-n', 'true']).status !== 0) {
    note('R1, R2 skipped: no passwordless sudo here')
  } else {
    const rhome = path.join(W, 'root-home');
    fs.mkdirSync(rhome, { recursive: true });
    const rootEnv = ['env', `HOME=${rhome}`, `TUNLION_CONFIG_DIR=${path.join(rhome, 'cfg')}`];
    // R2: no terminal, as a service or script runs it. Refused before any
    // code: exit 2, the reason, "Nothing was shared", no code-shaped token
    // and no shell line in the output, and nothing written under its own
    // fresh HOME and config dir (no offer, binding or key) except the
    // config dir itself and the permissions-migration stamp every command
    // writes at startup (platform::repair_sensitive_permissions).
    {
      const r2home = path.join(W, 'root-home-r2');
      fs.mkdirSync(r2home, { recursive: true });
      const r = spawnSync('sudo', ['-n', 'env', `HOME=${r2home}`, `TUNLION_CONFIG_DIR=${path.join(r2home, 'cfg')}`,
        BIN, '--server', BASE, 'add', '--allow', 'shell', '--expires', '10m'],
        { encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'] });
      const out = (r.stdout || '') + (r.stderr || '');
      const codeShaped = out.match(/\b[a-z]+(?:-[a-z]+)+-[0-9]{3,5}\b/i);
      const startup = new Set([path.join(r2home, 'cfg'), path.join(r2home, 'cfg', 'permissions-migration')]);
      const written = spawnSync('sudo', ['-n', 'find', r2home, '-mindepth', '1'], { encoding: 'utf8' }).stdout.split('\n')
        .filter((f) => f && !startup.has(f)).join('\n');
      record('R2 root without a terminal: refused before any code, says why',
        r.status === 2 && /root without a terminal/.test(out) && /Nothing was shared/.test(out)
          && !codeShaped && !/Shell on this device/.test(out) && written === '',
        `exit ${r.status}; code-shaped ${JSON.stringify(codeShaped && codeShaped[0])}; written ${JSON.stringify(written)}; said ${JSON.stringify(out.trim().slice(-300))}`);
    }
    // R1: at a terminal.
    {
      const rlog = path.join(W, 'add-root.log');
      const rcode = path.join(W, 'code-root');
      const r = spawn('sudo', ['-n', ...rootEnv, 'PTY_STEPS=[]',
        PY, path.join(__dirname, 'ptydrive.py'), rlog, rcode, '--', BIN, '--server', BASE, 'add', '--allow', 'shell', '--expires', '10m'], { stdio: 'ignore' });
      procs.push(r);
      const code = await waitFor(() => readOr(rcode).trim(), 30000, 200);
      const said = readOr(rlog).replace(/\r/g, '');
      const { ctx, page } = await openPage(browser, { width: 1280, height: 800 });
      let review = ''; let ran = false; let owner = null;
      if (code) {
        review = await redeem(page, code);
        await accept(page, 'r1-root');
        const shell = await runInShell(page, 'r1');
        ran = shell.ran;
        try { owner = fs.statSync(shell.marker).uid; } catch {}
      }
      record('R1 root at a terminal: both sides say "as root", the shell runs as root',
        !!code && /Shell on this device, as root/.test(said) && /Shell on that device, as root/.test(review) && ran && owner === 0,
        `code ${code}; host review ${/as root/.test(said)}; card ${JSON.stringify(review.replace(/\s+/g, ' ').slice(0, 160))}; marker ${ran}; owner uid ${owner}`);
      await ctx.close();
      spawnSync('sudo', ['-n', 'kill', String(r.pid)]);
    }
  }

  await browser.close();
  if (!results.length) record('arms', false, `no arm ran (TA_ONLY=${process.env.TA_ONLY || ''})`);
  finish(results.every((r) => r.pass) ? 0 : 1);
})().catch((e) => fail(String(e && e.stack || e)));
