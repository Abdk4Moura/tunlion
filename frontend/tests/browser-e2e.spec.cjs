// The browser app end to end, against the REAL built app in headless Chromium,
// the real Flask relay with a loopback TURN relay, and a real `tunlion` CLI in
// a scratch HOME. Every arm proves its claim one layer down (bytes on disk,
// output in the terminal, requests on the wire), never a UI label alone.
//
//   S1  temporary access: `tunlion add --allow shell --expires 10m`, the code
//       in the browser, Accept, Open shell; `echo ok` prints ok and `uname -a`
//       prints the host's uname
//   S2  the same code a second time, from a fresh browser: refused, no review
//   F1  CLI to browser: `tunlion send --code <file>`, the code in "Receive a
//       file", Save; the saved bytes hash to the sent file's sha256
//   F2  browser to CLI: "Create a code" in the browser, `tunlion receive
//       <code>`, a file picked on the peer row; the bytes on disk match
//   T1  telemetry is off by default: S1, S2, F1 and F2 send no request to
//       /api/telemetry, pagehide flushes included
//   T2  the "Send connection diagnostics" toggle on Devices turns it on: a
//       connect then sends events to /api/telemetry (the control for T1)
//   I1  /api/config advertises only TURN; every RTCPeerConnection the page
//       built holds the browser's own STUN and that TURN, and S1/F1/F2
//       connected under that config
//   R1  a reload in the middle of a shell session: the reloaded tab settles
//       (no session card stuck connecting, no stale terminal, the code box
//       one click away) and the host ends the session, saying why, instead
//       of holding it (temporary access has no reconnect)
//   R2  the guest R1 reloaded lands on Home told "Your temporary session
//       ended" with the code box ready, not on an empty Devices screen
//
//   TUNLION_BIN=... node frontend/tests/browser-e2e.spec.cjs
//   BE_OUT=<dir> keeps screenshots, logs and results.json there.
//   BE_PORT / TUNLION_TURN_PORT move the relay and the TURN listener.

const { spawn, spawnSync } = require('child_process');
const crypto = require('crypto');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const playwright = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));
const { chromium } = playwright;

process.env.TUNLION_TURN = '1';
process.env.TUNLION_TURN_PORT = process.env.TUNLION_TURN_PORT || '3497';
const { startTurn, turnEnv, stopTurn } = require('./lib/turn.cjs');

const ROOT = path.resolve(__dirname, '..', '..');
const BACKEND = path.join(ROOT, 'backend');
const PY = process.env.TUNLION_TEST_VENV || 'python3';
const BIN = process.env.TUNLION_BIN || 'tunlion';
const PORT = Number(process.env.BE_PORT || 8317);
const BASE = `http://127.0.0.1:${PORT}`;
const BROWSER_STUN = 'stun:stun.l.google.com:19302';
const W = fs.mkdtempSync(path.join(os.tmpdir(), 'be-'));
const OUT = process.env.BE_OUT || path.join(W, 'out');
fs.mkdirSync(OUT, { recursive: true });
const CLI_ENV = { ...process.env, HOME: path.join(W, 'home'), TUNLION_CONFIG_DIR: path.join(W, 'cfg') };
delete CLI_ENV.TUNLION_NONINTERACTIVE;
fs.mkdirSync(CLI_ENV.HOME, { recursive: true });

const procs = [];
const results = [];
const allLogs = [];
const contexts = [];
let lastPage = null;
const note = (m) => console.log('[be]', m);
const readOr = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const tick = (ms) => new Promise((r) => setTimeout(r, ms));
function record(arm, pass, detail) {
  results.push({ arm, pass, detail });
  console.log(`[be] ${pass ? 'PASS' : 'FAIL'} ${arm}: ${detail}`);
}
function finish(code) {
  fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify({ bin: BIN, results }, null, 1));
  for (const f of fs.readdirSync(W).filter((x) => x.endsWith('.log'))) { try { fs.copyFileSync(path.join(W, f), path.join(OUT, f)); } catch {} }
  try { fs.writeFileSync(path.join(OUT, 'tab-console.log'), allLogs.join('\n')); } catch {}
  for (const p of procs) { try { p.kill('SIGKILL'); } catch {} }
  stopTurn();
  process.exit(code);
}
async function fail(m) {
  record('fatal', false, m);
  try { if (lastPage) { await lastPage.screenshot({ path: path.join(OUT, 'fatal.png') }); fs.writeFileSync(path.join(OUT, 'fatal-page.txt'), await lastPage.evaluate(() => document.body.innerText)); } } catch {}
  finish(1);
}
// Poll a condition until it holds or the bound passes; the bound is a failure
// bound, never a pacing delay.
async function waitFor(fn, ms, step = 200) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const v = await fn();
    if (v) return v;
    await tick(step);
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
function getJson(p) {
  return new Promise((res, rej) => {
    http.get(`${BASE}${p}`, (r) => { let b = ''; r.on('data', (d) => { b += d; }); r.on('end', () => { try { res(JSON.parse(b)); } catch (e) { rej(e); } }); }).on('error', rej);
  });
}

// A CLI command in a pty (ptydrive.py), its log, and the first code it printed.
let runN = 0;
async function startCli(tag, args, { steps = [], wantCode = true, env = {} } = {}) {
  const n = ++runN;
  const log = path.join(W, `${tag}-${n}.log`);
  const codeFile = path.join(W, `code-${n}`);
  const p = spawn(PY, [path.join(__dirname, 'ptydrive.py'), log, codeFile, '--', BIN, '--server', BASE, ...args],
    { env: { ...CLI_ENV, ...env, PTY_STEPS: JSON.stringify(steps) }, stdio: 'ignore' });
  procs.push(p);
  let exit = null;
  p.on('exit', (c) => { exit = c; });
  let code = null;
  if (wantCode) {
    code = await waitFor(() => readOr(codeFile).trim(), 30000);
    if (!code) await fail(`${tag}: printed no code\n` + readOr(log).slice(-1500));
    note(`${tag} ${args.join(' ')} -> code ${code}`);
  }
  return {
    code,
    log: () => readOr(log).replace(/\r/g, ''),
    exited: () => exit,
    done: async (ms = 60000) => { await waitFor(() => exit !== null, ms); return exit; },
    kill: () => { try { p.kill('SIGTERM'); } catch {} },
  };
}

// Every request the browser makes to /api/telemetry, from any page of any
// context (beacons included), with its body.
const telemetry = [];
// Every RTCPeerConnection configuration any page constructed.
const pcConfigs = [];

async function openPage(browser, tag, { viewport = { width: 1280, height: 800 }, acceptDownloads = false } = {}) {
  const ctx = await browser.newContext({ viewport, acceptDownloads });
  contexts.push(ctx);
  ctx.on('request', (r) => {
    if (new URL(r.url()).pathname === '/api/telemetry') telemetry.push({ tag, at: Date.now(), type: r.resourceType(), body: r.postData() || '' });
  });
  await ctx.exposeBinding('__bePcConfig', (_src, cfg) => { pcConfigs.push({ tag, cfg }); });
  await ctx.addInitScript(() => {
    try { localStorage.setItem('tunlionLog', 'debug'); } catch {}
    const Orig = window.RTCPeerConnection;
    if (!Orig || Orig.__beWrapped) return;
    function Wrapped(cfg, ...rest) {
      try { window.__bePcConfig(JSON.parse(JSON.stringify(cfg || {}))); } catch {}
      return new Orig(cfg, ...rest);
    }
    Wrapped.prototype = Orig.prototype;
    Object.setPrototypeOf(Wrapped, Orig);
    Wrapped.__beWrapped = true;
    window.RTCPeerConnection = Wrapped;
  });
  const page = await ctx.newPage();
  lastPage = page;
  page.on('console', (m) => allLogs.push(`${Date.now()} [${tag}] ${m.type()} ${m.text()}`));
  page.on('pageerror', (e) => allLogs.push(`${Date.now()} [${tag}] pageerror ${e}`));
  await page.goto(`${BASE}/`, { waitUntil: 'domcontentloaded' });
  await page.getByPlaceholder('WORDS-AND-NUMBER').first().waitFor({ timeout: 20000 });
  return { ctx, page };
}

// Close as a person does: pagehide runs, so a pending telemetry flush would go.
async function closeAll(ctx) {
  for (const p of ctx.pages()) await p.close({ runBeforeUnload: true }).catch(() => {});
  await ctx.close().catch(() => {});
}

const card = (page) => page.getByTestId('temporary-access').first();
const phase = async (page) => (await card(page).count()) ? card(page).getAttribute('data-phase') : null;

async function enterCode(page, code, mode) {
  if (mode) await page.getByRole('radio', { name: mode }).first().click();
  await page.getByPlaceholder('WORDS-AND-NUMBER').first().fill(code);
  await page.getByTestId('code-connect').first().click();
}

async function redeemAndAccept(page, code, tag) {
  await enterCode(page, code);
  if (!(await waitFor(async () => (await phase(page)) === 'review', 60000))) await fail(`${tag}: no review for ${code}: phase ${await phase(page)}`);
  await page.screenshot({ path: path.join(OUT, `${tag}-review.png`) });
  await page.getByTestId('temporary-accept').click();
  if (!(await waitFor(async () => (await phase(page)) === 'active', 30000))) await fail(`${tag}: not active after Accept (phase ${await phase(page)})`);
}

const termText = (page) => page.locator('.xterm-rows').first().innerText().catch(() => '');
async function openShell(page) {
  await page.getByTestId('temporary-open-shell').click();
  await page.locator('[data-testid="term-host"]').first().waitFor({ timeout: 15000 });
  const prompt = await waitFor(async () => /[$#%>] *$/m.test(await termText(page)), 20000);
  await page.locator('[data-testid="term-host"]').first().click();
  return !!prompt;
}
async function typeLine(page, line) {
  await page.keyboard.type(line, { delay: 20 });
  await page.keyboard.press('Enter');
}

(async () => {
  startTurn((m) => fail(m));
  const back = spawn(PY, [path.join(BACKEND, 'app.py')], {
    cwd: BACKEND,
    env: { ...process.env, ...turnEnv(), PORT: String(PORT), FIL_ASYNC_MODE: 'eventlet', FIL_SELF_MONKEYPATCH: '1', FIL_CLAIM_LIMIT: '1000000' },
    stdio: ['ignore', fs.openSync(path.join(W, 'backend.log'), 'w'), fs.openSync(path.join(W, 'backend.log'), 'a')],
  });
  procs.push(back);
  if (!(await waitHealth(20000))) await fail('backend did not come up\n' + readOr(path.join(W, 'backend.log')).slice(-1500));
  note(`backend ${BASE}; tunlion ${spawnSync(BIN, ['--version'], { encoding: 'utf8' }).stdout.trim()}`);
  const served = await getJson('/api/config');
  const urlsOf = (servers) => (servers || []).flatMap((s) => [].concat(s && s.urls ? s.urls : []).map(String));
  const servedUrls = urlsOf(served.iceServers);
  const turnUrl = servedUrls.find((u) => /^turns?:/i.test(u));
  if (!turnUrl || servedUrls.some((u) => /^stuns?:/i.test(u))) await fail(`/api/config must advertise TURN only for I1, got ${JSON.stringify(servedUrls)}`);
  const browser = await chromium.launch({ headless: true });

  // ---- S1 + S2: temporary access, a working shell, the code is single use.
  {
    const host = await startCli('s1-add', ['add', '--allow', 'shell', '--expires', '10m']);
    const { ctx, page } = await openPage(browser, 's1');
    await redeemAndAccept(page, host.code, 's1');
    const prompt = await openShell(page);
    await typeLine(page, 'echo ok');
    const ok = await waitFor(async () => (await termText(page)).split('\n').some((l) => l.trim() === 'ok'), 15000);
    const uname = spawnSync('uname', ['-a'], { encoding: 'utf8' }).stdout.trim();
    await typeLine(page, 'uname -a');
    const flat = (s) => s.replace(/\s+/g, '');
    const un = await waitFor(async () => flat(await termText(page)).includes(flat(uname)), 15000);
    await page.screenshot({ path: path.join(OUT, 's1-shell.png') });
    record('S1 temporary access: review, accept, shell; echo ok and uname -a print on the host',
      prompt && !!ok && !!un && /Code claimed|Shell on this device/.test(host.log()),
      `prompt ${prompt}; ok line ${!!ok}; uname ${!!un} (${JSON.stringify(uname.slice(0, 80))}); terminal tail ${JSON.stringify((await termText(page)).trim().split('\n').slice(-4).join(' | '))}`);

    // S2: the same code from a fresh browser, while the first guest is in.
    const second = await openPage(browser, 's2');
    await enterCode(second.page, host.code);
    const refused = await waitFor(async () => {
      const t = await second.page.getByTestId('pair-error').first().innerText().catch(() => '');
      return t.trim() ? t.trim() : null;
    }, 30000);
    const reviewed = (await phase(second.page)) === 'review' || (await phase(second.page)) === 'active';
    await second.page.screenshot({ path: path.join(OUT, 's2-reused-code.png') });
    record('S2 the code works once: a second browser is refused and sees no review',
      !!refused && !reviewed, `error ${JSON.stringify(refused)}; review shown ${reviewed}; first guest still active ${(await phase(page)) === 'active'}`);
    await closeAll(second.ctx);
    await closeAll(ctx);
    host.kill();
    await host.done(15000);
  }

  // ---- F1: CLI to browser.
  {
    const payload = crypto.randomBytes(3 * 1024 * 1024 + 517);
    const src = path.join(W, 'to-browser.bin');
    fs.writeFileSync(src, payload);
    const sender = await startCli('f1-send', ['send', '--code', src]);
    const { ctx, page } = await openPage(browser, 'f1', { acceptDownloads: true });
    await enterCode(page, sender.code, 'Receive a file');
    const save = page.getByRole('button', { name: 'Save', exact: true }).first();
    const arrived = await waitFor(async () => (await save.count()) > 0, 60000);
    let got = null; let saved = null;
    if (arrived) {
      const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 30000 }), save.click()]);
      saved = path.join(W, 'f1-saved.bin');
      await dl.saveAs(saved);
      got = fs.readFileSync(saved);
    }
    const exit = await sender.done(30000);
    await page.screenshot({ path: path.join(OUT, 'f1-received.png') });
    record('F1 CLI to browser: the saved file is the sent bytes',
      !!got && got.length === payload.length && sha(got) === sha(payload) && exit === 0,
      `sent ${payload.length} B sha256 ${sha(payload).slice(0, 16)}; saved ${got ? got.length : 'none'} B sha256 ${got ? sha(got).slice(0, 16) : '-'}; send exit ${exit}`);
    await closeAll(ctx);
  }

  // ---- F2: browser to CLI.
  {
    const payload = crypto.randomBytes(2 * 1024 * 1024 + 311);
    const src = path.join(W, 'from-browser.bin');
    fs.writeFileSync(src, payload);
    const { ctx, page } = await openPage(browser, 'f2');
    await page.getByTestId('create-code').first().click();
    const code = await waitFor(async () => {
      const t = (await page.getByTestId('room-code').first().innerText().catch(() => '')).trim().toLowerCase();
      return /^[a-z]+(-[a-z]+)*-[0-9]{3,5}$/.test(t) ? t : null;
    }, 30000);
    if (!code) await fail('F2: the browser minted no code');
    const inbox = path.join(W, 'inbox');
    fs.mkdirSync(inbox, { recursive: true });
    const recv = await startCli('f2-receive', ['receive', code, '--dir', inbox, '--timeout', '120'], { wantCode: false });
    const tile = page.getByTestId('peer-tile').first();
    const ready = await waitFor(async () => (await tile.count()) > 0 && (await tile.locator('input[type="file"]').count()) > 0, 60000);
    let landed = null;
    if (ready) {
      await tile.locator('input[type="file"]').first().setInputFiles(src);
      landed = await waitFor(() => {
        const f = path.join(inbox, 'from-browser.bin');
        const b = fs.existsSync(f) ? fs.readFileSync(f) : null;
        return b && b.length === payload.length ? b : null;
      }, 60000);
    }
    const exit = await recv.done(30000);
    await page.screenshot({ path: path.join(OUT, 'f2-sent.png') });
    record('F2 browser to CLI: the received file is the picked bytes',
      !!landed && sha(landed) === sha(payload),
      `code ${code}; peer tile ${!!ready}; sent ${payload.length} B sha256 ${sha(payload).slice(0, 16)}; landed ${landed ? landed.length : 'none'} sha256 ${landed ? sha(landed).slice(0, 16) : '-'}; receive exit ${exit}; inbox ${JSON.stringify(fs.readdirSync(inbox))}; receive tail ${JSON.stringify(recv.log().slice(-300))}`);
    await closeAll(ctx);
  }

  // ---- T1: nothing went to /api/telemetry while it was off.
  const offSent = telemetry.filter((t) => ['s1', 's2', 'f1', 'f2'].includes(t.tag));
  // The relay prints one `TEL {"ev":"web:..."}` line per browser event it took
  // in (backend/app.py telemetry); T2 is the control that this count moves.
  const relayTel = () => (readOr(path.join(W, 'backend.log')).match(/"ev":"web:/g) || []).length;
  const backendTel = relayTel();
  record('T1 telemetry off by default: S1, S2, F1, F2 sent nothing to /api/telemetry',
    offSent.length === 0 && backendTel === 0, `browser requests ${offSent.length}; relay took in ${backendTel} browser events`);

  // ---- I1: the browser's own STUN, next to the TURN the relay advertised.
  {
    const offTags = ['s1', 'f1', 'f2'];
    const built = pcConfigs.filter((p) => offTags.includes(p.tag));
    const bad = built.filter((p) => {
      const u = urlsOf(p.cfg.iceServers);
      return !u.includes(BROWSER_STUN) || !u.includes(turnUrl);
    });
    const perTag = offTags.map((t) => `${t}:${built.filter((p) => p.tag === t).length}`).join(' ');
    record('I1 relay config is TURN only; every peer connection holds the browser STUN and that TURN, and connected',
      built.length > 0 && offTags.every((t) => built.some((p) => p.tag === t)) && bad.length === 0
        && results.filter((r) => /^(S1|F1|F2) /.test(r.arm)).every((r) => r.pass),
      `/api/config ${JSON.stringify(servedUrls)}; peer connections ${perTag}; first ${JSON.stringify(built[0] && urlsOf(built[0].cfg.iceServers))}; without both ${bad.length}`);
  }

  // ---- T2: the toggle turns it on, and a connect then reports.
  {
    const host = await startCli('t2-add', ['add', '--allow', 'shell', '--expires', '10m']);
    const { ctx, page } = await openPage(browser, 't2');
    await page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name: /^Devices/ }).click();
    const box = page.getByTestId('telemetry-checkbox');
    const wasOn = await box.isChecked();
    await box.check();
    const stored = await page.evaluate(() => localStorage.getItem('tunlion.telemetry'));
    await page.screenshot({ path: path.join(OUT, 't2-toggle.png') });
    await page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name: /^Home/ }).click();
    await redeemAndAccept(page, host.code, 't2');
    const sent = await waitFor(() => telemetry.some((t) => t.tag === 't2'), 30000);
    const relayGot = await waitFor(() => relayTel() > 0, 10000);
    const events = telemetry.filter((t) => t.tag === 't2').flatMap((t) => { try { return JSON.parse(t.body).map((e) => e.ev); } catch { return ['?']; } });
    record('T2 the Devices toggle turns diagnostics on; a connect then sends events',
      !wasOn && stored === '1' && !!sent && events.length > 0 && !!relayGot,
      `default checked ${wasOn}; stored ${JSON.stringify(stored)}; requests ${telemetry.filter((t) => t.tag === 't2').length}; events ${JSON.stringify([...new Set(events)])}; relay took in ${relayTel()}`);
    await closeAll(ctx);
    host.kill();
    await host.done(15000);
  }

  // ---- R1: reload in the middle of a shell session.
  {
    const host = await startCli('r1-add', ['add', '--allow', 'shell', '--expires', '10m']);
    const { ctx, page } = await openPage(browser, 'r1');
    await redeemAndAccept(page, host.code, 'r1');
    const prompt = await openShell(page);
    await typeLine(page, 'echo ok');
    const before = await waitFor(async () => (await termText(page)).split('\n').some((l) => l.trim() === 'ok'), 15000);
    const t0 = Date.now();
    await page.reload({ waitUntil: 'domcontentloaded' });
    // R2: where the reloaded guest lands, before anything is clicked. The
    // reload ended the session, so the guest is told so with the code box
    // ready, not sent to an empty Devices screen.
    const landing = async () => {
      const notice = await page.getByTestId('temporary-ended-notice').first().isVisible().catch(() => false);
      const codeBox = await page.getByPlaceholder('WORDS-AND-NUMBER').first().isVisible().catch(() => false);
      const empty = /No devices yet/.test(await page.evaluate(() => document.body.innerText).catch(() => ''));
      return { notice, codeBox, empty };
    };
    const landed = await waitFor(async () => { const l = await landing(); return l.notice || l.empty ? l : null; }, 15000)
      || await landing();
    const noticeText = landed.notice ? (await page.getByTestId('temporary-ended-notice').first().innerText()).trim() : '';
    await page.screenshot({ path: path.join(OUT, 'r2-landing.png') });
    record('R2 a guest whose session ended by reload is told so, with the code box ready',
      landed.notice && landed.codeBox && !landed.empty && /Your temporary session ended/.test(noticeText),
      `notice ${landed.notice} ${JSON.stringify(noticeText)}; code box ${landed.codeBox}; "No devices yet" shown ${landed.empty}`);
    // Settled: the session card came back live, or ended with a reason, or
    // the tab is a fresh page with no card and no terminal left over (a
    // returning visitor lands on Devices) whose code box is one click away.
    const settled = await waitFor(async () => {
      const ph = await phase(page);
      if (ph === 'active' || ph === 'ended') return `card ${ph}`;
      if (ph) return null;
      if (await page.getByTestId('terminal-overlay').count()) return null;
      await page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name: /^Home/ }).click().catch(() => {});
      return (await page.getByPlaceholder('WORDS-AND-NUMBER').first().isVisible().catch(() => false)) ? 'fresh page, code box' : null;
    }, 20000);
    const settledMs = Date.now() - t0;
    // The host holds nothing for a guest that is gone: the session ends and
    // the host says why.
    const hostEnded = await waitFor(() => host.exited() !== null, 30000);
    const why = host.log().trim().split('\n').pop();
    // Once the host has let go, the tab is still settled (no card left
    // connecting, no stale terminal).
    const after = await phase(page);
    const stable = settled && (after === null || after === 'ended' || after === 'active') && !(await page.getByTestId('terminal-overlay').count());
    await page.screenshot({ path: path.join(OUT, 'r1-after-reload.png') });
    record('R1 a reload mid-shell settles without a hang and the host lets go',
      prompt && !!before && !!settled && stable && !!hostEnded && /disconnected/.test(why),
      `before reload ok ${!!before}; settled as ${settled} after ${settledMs} ms; card after the host ended ${after}; host exit ${host.exited()}: ${JSON.stringify(why)}`);
    await closeAll(ctx);
    host.kill();
    await host.done(15000);
  }

  await browser.close();
  finish(results.every((r) => r.pass) ? 0 : 1);
})().catch((e) => fail(String(e && e.stack || e)));
