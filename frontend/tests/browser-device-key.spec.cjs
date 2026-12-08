// Browser device keys, end to end: the REAL built app in Chromium, the real
// Flask relay and a real `tunlion` daemon (TUNLION_BIN), each pairing driven
// by `tunlion add` in a pty.
//
// A browser is a device with a key: a non-extractable WebCrypto Ed25519 key in
// IndexedDB, proven on every link (bound to both DTLS fingerprints). Pairing
// by code records a `Pair` for that key and grants made under it; the
// daemon's access engine decides everything else.
//
// Allowed arms (each proven one layer down: a file the shell wrote, the bytes
// that landed, the daemon's own decision line):
//   A1  fresh visit, desktop: pair (files + shell), the key is non-extractable
//       and is the one the daemon recorded
//   A2  web shell runs a command on the daemon
//   A3  a file from the browser lands on the daemon
//   A4  a file from the daemon reaches the browser
//   A5  reload: same key, shell still works
//   A6  returning visitor (new tab): same key, shell still works
//   A7  phone width (390x844): shell works
//   A8  deep link (/c/<code>) on a phone: pairing by link works
// Denied arms (each with its control, and the engine's reason in the daemon
// log, so the refusal is the engine's):
//   D1  a browser with no shell grant: files allowed (control), shell refused
//       with "no-grant"
//   D2  an expired grant: shell allowed before (control), refused after the
//       pairing's --expires with an ended reason
//   D3  cleared IndexedDB: the old pair secret alone opens nothing (no key);
//       with the rest of the site data cleared too, pairing again starts with
//       only the new grants (files yes, shell no)
//   D4  a revoked grant (Revoke with owner proof, naming the files grant
//       the pairing made): files allowed before (control), refused after
//   D5  a frozen device (Freeze with owner proof): files allowed before
//       (control), files and shell refused after
//
//   TUNLION_BIN=... node frontend/tests/browser-device-key.spec.cjs
//   BDK_OUT=<dir> keeps screenshots, logs and results.json there.

const { spawn, spawnSync } = require('child_process');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const playwright = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));
const { chromium } = playwright;

const ROOT = path.resolve(__dirname, '..', '..');
const BACKEND = path.join(ROOT, 'backend');
const PY = process.env.TUNLION_TEST_VENV || 'python3';
const BIN = process.env.TUNLION_BIN || 'tunlion';
const PORT = Number(process.env.BDK_PORT || 8297);
const BASE = `http://127.0.0.1:${PORT}`;
const W = fs.mkdtempSync(path.join(os.tmpdir(), 'bdk-'));
const OUT = process.env.BDK_OUT || path.join(W, 'out');
fs.mkdirSync(OUT, { recursive: true });
const CFG = path.join(W, 'cfg');
const DROP = path.join(W, 'drop');
const PROOF = path.join(W, 'proof');
fs.mkdirSync(DROP, { recursive: true });
fs.mkdirSync(PROOF, { recursive: true });
const CLI_ENV = { ...process.env, HOME: path.join(W, 'home'), TUNLION_CONFIG_DIR: CFG, PTY_MENU_KEY: process.env.BDK_MENU_KEY || '1' };
fs.mkdirSync(CLI_ENV.HOME, { recursive: true });

const procs = [];
const results = [];
let backendLog = '';
let upProc = null;
const note = (m) => console.log('[bdk]', m);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const readOr = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
const upLog = () => readOr(path.join(W, 'up.log'));
function record(arm, pass, detail) {
  results.push({ arm, pass, detail });
  console.log(`[bdk] ${pass ? 'PASS' : 'FAIL'} ${arm}: ${detail}`);
}
function finish(code) {
  fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify({ bin: BIN, results }, null, 1));
  for (const f of ['up.log']) { try { fs.copyFileSync(path.join(W, f), path.join(OUT, f)); } catch {} }
  for (const f of fs.readdirSync(W).filter((x) => x.startsWith('add-'))) { try { fs.copyFileSync(path.join(W, f), path.join(OUT, f)); } catch {} }
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  process.exit(code);
}
const allLogs = [];
let lastPage = null;
async function fail(m) {
  record('fatal', false, m);
  try { fs.writeFileSync(path.join(OUT, 'tab-console.log'), allLogs.join('\n')); } catch {}
  try { if (lastPage) { await lastPage.screenshot({ path: path.join(OUT, 'fatal.png') }); fs.writeFileSync(path.join(OUT, 'fatal-page.txt'), await lastPage.evaluate(() => document.body.innerText)); } } catch {}
  finish(1);
}
function cli(args, extra = {}, input) {
  const r = spawnSync(BIN, args, { env: { ...CLI_ENV, ...extra }, encoding: 'utf8', timeout: 60000, input });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

async function waitHealth(ms) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const up = await new Promise((res) => {
      const q = http.get(`${BASE}/api/health`, (r) => { r.resume(); res(r.statusCode === 200); });
      q.on('error', () => res(false));
      q.setTimeout(1000, () => { q.destroy(); res(false); });
    });
    if (up) return true;
    await sleep(300);
  }
  return false;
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

// `tunlion add` in a pty; resolves with {code, done} where done() waits for its exit.
let addN = 0;
async function startAdd(args, extraEnv = {}) {
  const n = ++addN;
  const log = path.join(W, `add-${n}.log`);
  const codeFile = path.join(W, `code-${n}`);
  // Chosen words, as a person types them: the code screen then shows the code.
  const words = `violet-harbor-${['ghi', 'jkl', 'ghk', 'hij', 'kjl', 'lkg', 'gjk'][n % 7]}`;
  const p = spawn(PY, [path.join(__dirname, 'ptydrive.py'), log, codeFile, '--', BIN, 'add', '--server', BASE, '--word', words, ...args], { env: { ...CLI_ENV, ...extraEnv }, stdio: 'ignore' });
  procs.push(p);
  let exit = null;
  p.on('exit', (c) => { exit = c; });
  const code = await waitFor(() => readOr(codeFile).trim(), 30000, 200);
  if (!code) fail(`add #${n} printed no code\n` + readOr(log).slice(-1500));
  note(`add #${n} ${args.join(' ')} -> code ${code}`);
  return {
    code,
    log: () => readOr(log).replace(/\r/g, '').replace(/\s+/g, ' '),
    done: async () => { await waitFor(() => exit !== null, 60000, 200); return exit; },
  };
}

async function newContext(browser, viewport, name) {
  const ctx = await browser.newContext({ viewport });
  await ctx.addInitScript((n) => {
    try { if (!localStorage.getItem('tunlion.deviceName')) localStorage.setItem('tunlion.deviceName', n) } catch {}
    try { localStorage.setItem('tunlionLog', 'debug') } catch {}
  }, name);
  return ctx;
}

async function openPage(ctx, url, logs) {
  const page = await ctx.newPage();
  lastPage = page;
  page.on('console', (m) => { const l = `${Date.now()} ${m.type()} ${m.text()}`; logs.push(l); allLogs.push(l); });
  page.on('pageerror', (e) => { const l = `${Date.now()} pageerror ${e}`; logs.push(l); allLogs.push(l); });
  await page.goto(url, { waitUntil: 'domcontentloaded' });
  return page;
}

// This browser's device key record, read from IndexedDB in the page.
async function heldKey(page) {
  return page.evaluate(() => new Promise((resolve) => {
    const req = indexedDB.open('tunlion', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('device');
    req.onerror = () => resolve(null);
    req.onsuccess = () => {
      const db = req.result;
      const t = db.transaction('device', 'readonly').objectStore('device').get('key');
      t.onsuccess = () => {
        const r = t.result;
        resolve(r ? { pub: r.cert.devicePub, extractable: r.privateKey.extractable, type: r.privateKey.algorithm.name } : null);
        db.close();
      };
      t.onerror = () => { resolve(null); db.close(); };
    };
  }));
}

async function pairInPage(page, code, { viaLink = false } = {}) {
  // The code box is on Home.
  const radio = page.getByRole('radio', { name: 'Remember a device' }).first();
  if (!(await radio.isVisible().catch(() => false))) {
    const home = page.getByRole('button', { name: /^Home/ });
    if (await home.count()) await home.first().click().catch(() => {});
  }
  if (!viaLink) {
    await page.getByRole('radio', { name: 'Remember a device' }).first().click();
    await page.locator('#tl-code-w').fill(code);
    await page.getByTestId('code-connect').first().click();
  } else {
    await page.getByRole('radio', { name: 'Remember a device' }).first().click();
    await page.getByTestId('code-connect').first().click();
  }
  const banner = page.getByRole('region', { name: 'Remember this device?' }).first();
  await banner.waitFor({ timeout: 60000 });
  const suggested = await banner.locator('input').inputValue();
  await banner.getByRole('button', { name: 'Remember' }).click();
  return suggested;
}

const knownNames = (page) => page.evaluate(() => {
  try { return JSON.parse(localStorage.getItem('filament-known-devices') || '[]').map((d) => d.name) } catch { return [] }
});

function row(page, name) {
  return page.locator('[data-testid="peer-tile"]', { has: page.locator('b', { hasText: new RegExp('^' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '$') }) }).first();
}

async function waitOnline(page, name, ms = 60000) {
  return waitFor(async () => (await row(page, name).count()) > 0 && (await row(page, name).getByRole('button', { name: `open a shell on ${name}` }).count()) > 0, ms, 500);
}

// Open a shell on `name`, run a command that writes a marker file on the
// daemon's host, and report whether the file appeared (the shell really ran)
// and what the terminal showed.
let shellN = 0;
async function closeShell(page, name) {
  for (const label of [`close the shell on ${name}`, `end the shell on ${name}`]) {
    const b = page.getByRole('button', { name: label });
    if (await b.count()) { await b.first().click({ timeout: 5000 }).catch(() => {}); await sleep(500); }
    if (!(await page.locator('[data-testid="terminal-overlay"], [data-testid="term-host"]').count())) return;
  }
}
async function tryShell(page, name, ms = 20000) {
  const n = ++shellN;
  const marker = path.join(PROOF, `shell-${n}`);
  await closeShell(page, name);
  await row(page, name).getByRole('button', { name: `open a shell on ${name}` }).click({ timeout: 15000 });
  const host = page.locator('[data-testid="term-host"]').first();
  await host.waitFor({ timeout: 15000 });
  const rows = page.locator('.xterm-rows').first();
  // Type only once the shell has printed its prompt (or the open was refused).
  await waitFor(async () => /[$#] *$|refused|ask/im.test(await rows.innerText().catch(() => '')) || (await page.getByTestId('ask-panel').count()) > 0, 10000, 300);
  await host.click();
  await page.keyboard.press('Control+C');
  await sleep(300);
  await page.keyboard.type(`echo bdk-$((6*7)) > ${marker}`, { delay: 40 });
  await page.keyboard.press('Enter');
  const ran = await waitFor(() => readOr(marker).trim() === 'bdk-42', ms, 300);
  const text = await rows.innerText().catch(() => '');
  const ask = await page.getByTestId('ask-panel').count();
  await page.keyboard.press('Escape').catch(() => {});
  await closeShell(page, name);
  return { ran: !!ran, text: text.replace(/\s+/g, ' ').slice(-300), ask: ask > 0 };
}

// Send a file from the browser to `name`; did it land, byte for byte?
let sendN = 0;
async function trySend(page, name, ms = 30000) {
  const n = ++sendN;
  const body = crypto.randomBytes(48 * 1024);
  const f = path.join(W, `from-browser-${n}.bin`);
  fs.writeFileSync(f, body);
  const input = row(page, name).locator('input[type=file]').first();
  await input.setInputFiles(f);
  const landed = await waitFor(() => {
    const p = path.join(DROP, path.basename(f));
    return fs.existsSync(p) && fs.readFileSync(p).equals(body);
  }, ms, 400);
  return !!landed;
}

// The daemon's decision lines for files from `who` since log offset `from`.
const gateLines = (from) => upLog().slice(from).split('\n').filter((l) => /transfer-gate:|refused|ended|no grant|frozen|revoked|closed the link|request/i.test(l)).slice(-12);

(async () => {
  const be = spawn(PY, ['app.py'], { cwd: BACKEND, env: { ...process.env, PORT: String(PORT), FIL_ASYNC_MODE: 'threading', FIL_CLAIM_LIMIT: '1000000', FIL_SECRET: 'bdk', FIL_PING_TIMEOUT: '120', FIL_PING_INTERVAL: '25' }, stdio: ['ignore', 'pipe', 'pipe'] });
  procs.push(be);
  be.stdout.on('data', (d) => { backendLog += d; });
  be.stderr.on('data', (d) => { backendLog += d; });
  if (!(await waitHealth(20000))) fail('relay never healthy\n' + backendLog.slice(-1500));
  const ver = cli(['--version']).out.trim();
  const sha = crypto.createHash('sha256').update(fs.readFileSync(spawnSync('sh', ['-c', `command -v ${BIN}`], { encoding: 'utf8' }).stdout.trim() || BIN)).digest('hex');
  note(`relay up; ${ver}; binary sha256 ${sha}`);
  results.push({ arm: 'binary', pass: true, detail: `${ver} sha256 ${sha}` });

  const browser = await chromium.launch({ headless: true });
  results.push({ arm: 'browser', pass: true, detail: `chromium ${browser.version()}` });
  const logsA = [];

  // ---- A1: fresh visit, desktop, pair for files + shell --------------------
  const ctxA = await newContext(browser, { width: 1200, height: 900 }, 'Ana browser');
  const add1 = await startAdd(['--allow', 'transfer,shell']);
  let page = await openPage(ctxA, `${BASE}/rooms/bdk-${Date.now()}`, logsA);
  const daemonName = await pairInPage(page, add1.code);
  const add1Exit = await add1.done();
  const key1 = await heldKey(page);
  const devices = JSON.parse(readOr(path.join(CFG, 'devices.json')) || '[]');
  const rec1 = devices.find((d) => d.deviceCert && key1 && d.deviceCert.devicePub === key1.pub);
  record('A1 fresh visit pairs, key non-extractable and recorded',
    add1Exit === 0 && key1 && key1.extractable === false && key1.type === 'Ed25519' && !!rec1 && rec1.provesKey === true && /until/.test(add1.log()),
    `add exit ${add1Exit}; key ${JSON.stringify(key1)}; daemon record ${rec1 ? rec1.name + ' provesKey=' + rec1.provesKey : 'none'}; add says "${(/[^.]*may [^.]*until[^.]*/.exec(add1.log()) || [''])[0].trim()}"`);
  if (!rec1) fail('the daemon did not record the browser key\n' + add1.log().slice(-2000));
  const browserA = rec1.name;
  await page.screenshot({ path: path.join(OUT, 'a1-paired-desktop.png') });

  // The daemon, as a person runs it.
  upProc = spawn(BIN, ['up', '--server', BASE, '--dir', DROP, '--no-interactive'], { env: { ...CLI_ENV, TUNLION_LOG: 'debug' }, stdio: ['ignore', fs.openSync(path.join(W, 'up.log'), 'w'), fs.openSync(path.join(W, 'up.log'), 'a')] });
  procs.push(upProc);
  await page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name: /^Devices|^Home/ }).first().click().catch(() => {});
  if (!(await waitOnline(page, daemonName, 90000))) fail(`${daemonName} never came online in the tab ${JSON.stringify(await knownNames(page))}`);

  // ---- A2..A4 ---------------------------------------------------------------
  let s = await tryShell(page, daemonName);
  record('A2 web shell runs on the daemon', s.ran, JSON.stringify(s));
  record('A3 file browser -> daemon lands', await trySend(page, daemonName), `drop ${DROP}`);
  const outFile = path.join(W, 'to-browser.txt');
  fs.writeFileSync(outFile, 'hello browser ' + Date.now());
  const sent = cli(['send', outFile, '--to', browserA, '--server', BASE, '--timeout', '20']);
  // A received file waits in the transfers list; the person saves it.
  const save = page.getByRole('button', { name: 'Save' }).first();
  const accept = page.getByRole('button', { name: 'Accept' }).first();
  await waitFor(async () => (await save.count()) > 0 || (await accept.count()) > 0, 30000, 300);
  if (!(await save.count()) && (await accept.count())) { await accept.click(); await waitFor(async () => (await save.count()) > 0, 30000, 300); }
  const dl = page.waitForEvent('download', { timeout: 15000 }).catch(() => null);
  if (await save.count()) await save.click();
  const d = await dl;
  const got = d ? readOr(await d.path()) : '';
  record('A4 file daemon -> browser arrives', sent.code === 0 && got === readOr(outFile), `send exit ${sent.code}; browser got ${got ? got.length + ' bytes' : 'nothing'}${sent.code ? '; ' + sent.out.slice(-300) : ''}`);

  // ---- A5 reload, A6 returning visitor, A7 phone width ------------------------
  await page.reload({ waitUntil: 'domcontentloaded' });
  await waitOnline(page, daemonName);
  const key5 = await heldKey(page);
  s = await tryShell(page, daemonName);
  record('A5 reload keeps the key and the shell', s.ran && key5?.pub === key1.pub, `same key ${key5?.pub === key1.pub}; ${JSON.stringify(s)}`);
  await page.close();
  page = await openPage(ctxA, `${BASE}/`, logsA);
  await waitOnline(page, daemonName);
  s = await tryShell(page, daemonName);
  record('A6 returning visitor (new tab) keeps the shell', s.ran && (await heldKey(page))?.pub === key1.pub, JSON.stringify(s));
  await page.setViewportSize({ width: 390, height: 844 });
  await sleep(500);
  s = await tryShell(page, daemonName);
  await page.screenshot({ path: path.join(OUT, 'a7-phone.png') });
  record('A7 phone width shell', s.ran, JSON.stringify(s));

  // ---- D1 + A8: deep link on a phone, files only ------------------------------
  const ctxB = await newContext(browser, { width: 390, height: 844 }, 'Ben phone');
  const logsB = [];
  const add2 = await startAdd([], { TUNLION_LOG: 'debug' });
  const pageB = await openPage(ctxB, `${BASE}/c/${add2.code}`, logsB);
  await pairInPage(pageB, add2.code, { viaLink: true });
  const add2Exit = await add2.done();
  const keyB = await heldKey(pageB);
  const recB = JSON.parse(readOr(path.join(CFG, 'devices.json'))).find((x) => x.deviceCert?.devicePub === keyB?.pub);
  record('A8 deep link pairing on a phone', add2Exit === 0 && !!recB, `add exit ${add2Exit}; record ${recB?.name}`);
  await waitOnline(pageB, daemonName);
  const offB = upLog().length;
  const filesB = await trySend(pageB, daemonName);
  s = await tryShell(pageB, daemonName, 10000);
  await pageB.screenshot({ path: path.join(OUT, 'd1-no-shell-grant-phone.png') });
  const linesB = gateLines(offB);
  record('D1 no shell grant: files yes (control), shell refused by the engine',
    filesB && !s.ran && /no.grant|not granted/i.test(s.text + ' ' + linesB.join(' ') + (s.ask ? ' not granted' : '')),
    `files ${filesB}; shell ran ${s.ran}; ask panel ${s.ask}; terminal "${s.text}"; daemon ${JSON.stringify(linesB)}`);

  // ---- A9: the remedy the refusal offers works: ask, the owner approves ------
  await closeShell(pageB, daemonName);
  await row(pageB, daemonName).getByRole('button', { name: `open a shell on ${daemonName}` }).click();
  await pageB.getByTestId('ask-panel').waitFor({ timeout: 15000 });
  await pageB.getByTestId('ask-h').click();
  const waiting = pageB.getByTestId('ask-waiting');
  await waiting.waitFor({ timeout: 15000 });
  const reqId = await waitFor(async () => (/request (\d+)/.exec(await waiting.innerText().catch(() => '')) || [])[1], 15000, 300);
  const approve = reqId ? cli(['requests', 'approve', reqId, '--for', '1h']) : { code: -1, out: 'no request id shown' };
  await sleep(2000);
  await closeShell(pageB, daemonName);
  const afterAsk = await tryShell(pageB, daemonName);
  record('A9 the refusal\'s remedy works: ask, approve, shell opens',
    afterAsk.ran && approve.code === 0,
    `request ${reqId}; approve ${approve.code} ${approve.out.trim().split('\n').slice(-2).join(' ')}; then ${JSON.stringify(afterAsk)}`);

  // ---- D2: an expired grant ---------------------------------------------------
  const ctxC = await newContext(browser, { width: 1200, height: 900 }, 'Cy browser');
  const logsC = [];
  const add3 = await startAdd(['--allow', 'transfer,shell', '--expires', '75s']);
  const pageC = await openPage(ctxC, `${BASE}/`, logsC);
  await pairInPage(pageC, add3.code);
  await add3.done();
  // The pair (and its grants) end 75 s after `add` recorded them, which is
  // before it exits; 90 s after the exit is past that end.
  const t3 = Date.now();
  await waitOnline(pageC, daemonName);
  const before = await tryShell(pageC, daemonName);
  const wait = 90000 - (Date.now() - t3);
  if (wait > 0) await sleep(wait);
  await pageC.reload({ waitUntil: 'domcontentloaded' });
  await waitOnline(pageC, daemonName);
  const offC = upLog().length;
  const after = await tryShell(pageC, daemonName, 10000);
  await pageC.screenshot({ path: path.join(OUT, 'd2-expired.png') });
  record('D2 expired grant: allowed before (control), refused after',
    before.ran && !after.ran && /ended|expired|cascade|no longer|refused/i.test(after.text + ' ' + gateLines(offC).join(' ')),
    `before ${before.ran}; after ${after.ran}; terminal "${after.text}"; daemon ${JSON.stringify(gateLines(offC))}`);

  // ---- D3: cleared IndexedDB ---------------------------------------------------
  page = await openPage(ctxA, `${BASE}/`, logsA);
  await page.evaluate(() => new Promise((r) => { const q = indexedDB.deleteDatabase('tunlion'); q.onsuccess = q.onerror = q.onblocked = () => r(); }));
  await page.reload({ waitUntil: 'domcontentloaded' });
  await waitOnline(page, daemonName);
  const key3 = await heldKey(page);
  const offA = upLog().length;
  const stale = await tryShell(page, daemonName, 10000);
  const staleSend = await trySend(page, daemonName, 12000);
  record('D3a cleared IndexedDB: the old pair secret alone opens nothing',
    key3 && key3.pub !== key1.pub && !stale.ran && !staleSend,
    `new key ${key3?.pub !== key1.pub}; shell ${stale.ran}; files ${staleSend}; daemon ${JSON.stringify(gateLines(offA))}`);
  // D3c: a page with the pair secret but not the key gets nothing sent to it.
  const leak = path.join(W, 'for-ana-only.txt');
  fs.writeFileSync(leak, 'for the key, not the secret');
  const dl3 = page.waitForEvent('download', { timeout: 20000 }).catch(() => null);
  const offLeak = upLog().length;
  const leakSend = cli(['send', leak, '--to', browserA, '--server', BASE, '--timeout', '20']);
  const got3 = await dl3;
  const offers = await page.getByRole('button', { name: /^(Save|Accept)$/ }).count();
  // The daemon's own link did not carry it: its warm path refused the link
  // that holds only the secret, or found no link it may use.
  const warm = upLog().slice(offLeak).split('\n').filter((l) => l.includes(browserA) && /warm-send|warm-miss/.test(l));
  const carried = warm.some((l) => /riding the daemon's link/.test(l));
  record('D3c the pair secret without the key receives nothing from a send',
    leakSend.code !== 0 && !got3 && offers === 0 && /did not prove|device key/i.test(leakSend.out) && warm.length > 0 && !carried,
    `send exit ${leakSend.code}: ${leakSend.out.trim().split('\n').slice(-2).join(' ')}; download ${!!got3}; offers shown ${offers}; daemon warm path ${JSON.stringify(warm.slice(0, 3).map((l) => l.slice(0, 200)))}`);

  // Then the rest of the site data goes too (what "clear site data" does):
  // the browser pairs again from nothing.
  await page.evaluate(() => { try { localStorage.removeItem('filament-known-devices') } catch {} });
  await page.reload({ waitUntil: 'domcontentloaded' });
  const add4 = await startAdd([]);
  const repaired = await pairInPage(page, add4.code);
  await add4.done();
  await waitOnline(page, repaired || daemonName);
  const offA2 = upLog().length;
  const files4 = await trySend(page, repaired || daemonName);
  const shell4 = await tryShell(page, repaired || daemonName, 10000);
  record('D3b paired again: only the new grants (files yes, shell no)',
    files4 && !shell4.ran,
    `files ${files4}; shell ${shell4.ran}; terminal "${shell4.text}"; daemon ${JSON.stringify(gateLines(offA2))}`);

  // ---- D4 + D5: a revoked grant and a frozen device, with owner proof ----------
  // The daemon gets an owner (setup). Controls first: both browsers' files land.
  const setup = cli(['setup', '--posture', 'files', '--phrase-out', path.join(W, 'phrase.txt'), '--yes', '--json']);
  const phrase = readOr(path.join(W, 'phrase.txt'));
  const ctlB = await trySend(pageB, daemonName);
  const ctlA = await trySend(page, repaired || daemonName);
  const filesGrantB = (/pair: recorded pair [0-9a-f]+ and grants .*?files=([0-9a-f]{64})/.exec(add2.log()) || [])[1];
  const rv = filesGrantB ? cli(['pending', 'add', 'revoke', filesGrantB, '--json']) : { code: -1, out: 'no grant hash in the add log' };
  const rc1 = cli(['pending', 'confirm', '--phrase-file', '-', '--yes', '--json'], {}, phrase);
  await sleep(3000);
  const offR = upLog().length;
  const revoked = await trySend(pageB, daemonName, 15000);
  record('D4 revoked grant: files before (control), refused after',
    setup.code === 0 && ctlB && !revoked && rv.code === 0 && rc1.code === 0,
    `setup ${setup.code}; before ${ctlB}; revoke ${rv.code}/${rc1.code} (${filesGrantB || 'no hash'}); after ${revoked}; daemon ${JSON.stringify(gateLines(offR))}${setup.code ? ' ' + setup.out.slice(-300) : ''}${rv.code ? ' ' + rv.out.slice(-300) : ''}`);
  const fz = cli(['pending', 'add', 'freeze', key3.pub, '--json']);
  const cf = cli(['pending', 'confirm', '--phrase-file', '-', '--yes', '--json'], {}, phrase);
  await sleep(3000);
  const offF = upLog().length;
  const frozen = await trySend(page, repaired || daemonName, 15000);
  const shellF = await tryShell(page, repaired || daemonName, 8000);
  record('D5 frozen device: files before (control), refused after',
    ctlA && !frozen && !shellF.ran && fz.code === 0 && cf.code === 0,
    `before ${ctlA}; freeze ${fz.code}/${cf.code}; files after ${frozen}; shell after ${shellF.ran}; daemon ${JSON.stringify(gateLines(offF))}`);
  await page.screenshot({ path: path.join(OUT, 'd5-frozen.png') });

  await browser.close();
  const failed = results.filter((r) => !r.pass);
  note(`${results.length - failed.length} passed, ${failed.length} failed; evidence in ${OUT}`);
  if (failed.length) {
    fs.writeFileSync(path.join(OUT, 'tab-console.log'), [...logsA, ...logsB, ...logsC].join('\n'));
  }
  finish(failed.length ? 1 : 0);
})().catch((e) => fail(String((e && e.stack) || e)));
