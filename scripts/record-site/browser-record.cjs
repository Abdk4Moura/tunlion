// The browser-app captures for the site, driven by browser.sh (which sets the
// RS_* environment). Starts the commit's backend on a free 127.0.0.1 port,
// runs the commit's CLI in a pty (the commit's frontend/tests/ptydrive.py),
// drives Chromium through the real flows, records the page with the CDP
// screencast (page pixels only, no browser chrome) and writes WebP stills,
// VP9 WebM loops and manifest-browser.json.
//
// Nothing leaves the host: Chromium resolves no name but 127.0.0.1, every
// request to another origin is aborted, and the CLI talks only to the local
// backend (--server).
'use strict';
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { chromium } = require('playwright');

const E = process.env;
const APP = E.RS_APP, BIN = E.RS_BIN, PY = E.RS_PY, W = E.RS_W, RAW = E.RS_RAW, PUB = E.RS_PUB;
const SHA = E.RS_SHA, FFMPEG = E.RS_FFMPEG, TPY = E.RS_TOOLS_PY, CHROME = E.RS_CHROME, PTYDRIVE = E.RS_PTYDRIVE;
const THEMES = (E.RS_THEMES || 'light dark').split(/\s+/).filter(Boolean);
const ONLY = (E.RS_ONLY || 'receive shell').split(/\s+/).filter(Boolean);
const VIEW = { width: 1280, height: 800 };
const DEVICE = 'studio';

const tick = (ms) => new Promise((r) => setTimeout(r, ms));
const say = (m) => console.log(`[browser] ${m}`);
const readOr = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
const procs = [];
const manifest = [];
const failures = [];
let BASE = '';

async function waitFor(fn, ms, step = 100) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const v = await fn().catch(() => null);
    if (v) return v;
    await tick(step);
  }
  return null;
}
function freePort() {
  return new Promise((res, rej) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); });
    s.on('error', rej);
  });
}
function health() {
  return new Promise((res) => {
    const q = http.get(`${BASE}/api/health`, (r) => { r.resume(); res(r.statusCode === 200); });
    q.on('error', () => res(false));
    q.setTimeout(1000, () => { q.destroy(); res(false); });
  });
}
function track(p) { procs.push(p); fs.appendFileSync(path.join(W, 'pids'), `${p.pid}\n`); return p; }

// ---- the CLI in a pty: its log and the first code it printed
let runN = 0;
const CLI_HOME = path.join(W, 'home');
const CLI_ENV = {
  ...E, HOME: CLI_HOME, TUNLION_CONFIG_DIR: path.join(W, 'cfg'), TUNLION_AUTO_PROXY: '0',
  NO_COLOR: '1', TUNLION_COLOR: 'never',
};
delete CLI_ENV.TUNLION_NONINTERACTIVE;
delete CLI_ENV.TUNLION_SERVER;
async function startCli(tag, args, { cwd } = {}) {
  const n = ++runN;
  const log = path.join(W, `${tag}-${n}.log`);
  const codeFile = path.join(W, `code-${n}`);
  const p = track(spawn(PY, [PTYDRIVE, log, codeFile, '--', BIN, '--server', BASE, '--name-as', DEVICE, ...args],
    { env: CLI_ENV, cwd: cwd || CLI_HOME, stdio: 'ignore' }));
  let exit = null;
  p.on('exit', (c) => { exit = c; });
  const code = await waitFor(async () => readOr(codeFile).trim(), 30000);
  if (!code) throw new Error(`${tag}: printed no code: ${readOr(log).slice(-800)}`);
  return {
    code,
    log: () => readOr(log).replace(/\r/g, ''),
    done: async (ms = 30000) => { await waitFor(async () => exit !== null, ms); return exit; },
    kill: () => { try { p.kill('SIGTERM'); } catch {} },
    saveLog: () => { try { fs.copyFileSync(log, path.join(RAW, `cli-${tag}-${n}.log`)); } catch {} },
  };
}

// ---- screencast recorder: page pixels with their times; waits are cut later
class Recorder {
  constructor(page, dir) { this.page = page; this.dir = dir; this.frames = []; this.cuts = []; fs.mkdirSync(dir, { recursive: true }); }
  async start() {
    this.cdp = await this.page.context().newCDPSession(this.page);
    this.cdp.on('Page.screencastFrame', (f) => {
      const now = Date.now() / 1000;
      const ts = f.metadata && f.metadata.timestamp && Math.abs(f.metadata.timestamp - now) < 2 ? f.metadata.timestamp : now;
      if (!this.stopped) {
        const file = path.join(this.dir, `f${String(this.frames.length).padStart(5, '0')}.jpg`);
        fs.writeFileSync(file, Buffer.from(f.data, 'base64'));
        this.frames.push({ file, t: ts });
      }
      this.cdp.send('Page.screencastFrameAck', { sessionId: f.sessionId }).catch(() => {});
    });
    await this.cdp.send('Page.startScreencast', { format: 'jpeg', quality: 92, maxWidth: VIEW.width * 2, maxHeight: VIEW.height * 2, everyNthFrame: 1 });
    this.t0 = Date.now() / 1000;
    // A static page sends no frames: nudge one out so the loop starts on it.
    await this.page.evaluate(() => new Promise((r) => requestAnimationFrame(() => r())));
    await tick(300);
  }
  // A network wait (claim, connect, review round trip): kept at most `keep`
  // seconds long in the loop.
  async cut(fn, keep = 0.35) {
    const a = Date.now() / 1000;
    try { return await fn(); } finally { this.cuts.push([a, Date.now() / 1000, keep]); }
  }
  async stop(hold) {
    await tick(hold * 1000 + 200);
    this.t1 = Date.now() / 1000;
    this.stopped = true;
    await this.cdp.send('Page.stopScreencast').catch(() => {});
  }
  // Map a wall time onto the loop's time, shrinking each cut.
  map(t) {
    let out = t - this.t0;
    for (const [a, b, keep] of this.cuts) {
      const len = b - a;
      if (len <= keep) continue;
      if (t >= b) out -= len - keep;
      else if (t > a) out -= (t - a) - (t - a) * keep / len;
    }
    return out;
  }
  async encode(out) {
    const fr = this.frames.filter((f) => f.t >= this.t0 - 0.5);
    if (fr.length < 5) throw new Error(`only ${fr.length} frames for ${out}`);
    // A constant 30 fps sequence: each output frame is the newest screencast
    // frame at that (cut-mapped) time. Links, not copies.
    const seq = path.join(this.dir, 'seq');
    fs.rmSync(seq, { recursive: true, force: true });
    fs.mkdirSync(seq);
    const mt = fr.map((f) => Math.max(0, this.map(f.t)));
    const total = this.map(this.t1);
    let j = 0, n = 0;
    for (let k = 0; k / 30 < total; k++) {
      while (j + 1 < fr.length && mt[j + 1] <= k / 30) j++;
      fs.linkSync(fr[j].file, path.join(seq, `s${String(k).padStart(5, '0')}.jpg`));
      n++;
    }
    const r = spawnSync(FFMPEG, ['-y', '-hide_banner', '-loglevel', 'error', '-framerate', '30', '-i', path.join(seq, 's%05d.jpg'),
      '-vf', `scale=${VIEW.width}:${VIEW.height}:flags=lanczos,format=yuv420p`,
      '-c:v', 'libvpx-vp9', '-b:v', '0', '-crf', '34', '-row-mt', '1', '-deadline', 'good', '-cpu-used', '2',
      '-g', '300', '-an', out], { encoding: 'utf8' });
    if (r.status !== 0) throw new Error(`ffmpeg ${out}: ${r.stderr}`);
    fs.rmSync(seq, { recursive: true, force: true });
    return { seconds: +(n / 30).toFixed(2), frames: fr.length };
  }
}

// ---- stills: PNG at 2x to WebP
function toWebp(png, out) {
  const r = spawnSync(TPY, ['-I', '-c', `import sys
from PIL import Image
im = Image.open(sys.argv[1]).convert('RGB')
im.save(sys.argv[2], 'WEBP', quality=90, method=6)
print(im.size)`, png, out], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`webp ${out}: ${r.stderr}`);
  return r.stdout.trim();
}
async function still(page, name, theme) {
  const png = path.join(RAW, `${name}-${theme}.png`);
  await page.screenshot({ path: png, animations: 'disabled', caret: 'hide' });
  const out = path.join(PUB, `${name}-${theme}.webp`);
  const size = toWebp(png, out);
  say(`still ${path.basename(out)} ${size}`);
  return path.basename(out);
}

// Type like a person: 12 to 18 characters a second, a little uneven.
async function human(page, text) {
  for (const ch of text) {
    await page.keyboard.type(ch);
    await tick(55 + Math.floor(Math.random() * 28));
  }
}
const beat = (ms = 450) => tick(ms);

// No public address may show on a published frame.
async function assertNoPublicIp(page, what) {
  const txt = await page.evaluate(() => document.body.innerText);
  const ips = (txt.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []).filter((ip) =>
    !/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|203\.0\.113\.|192\.0\.2\.|0\.)/.test(ip));
  if (ips.length) throw new Error(`${what}: a public address is on the page: ${ips.join(', ')}`);
}

async function newPage(browser, theme, { downloads = false } = {}) {
  const ctx = await browser.newContext({ viewport: VIEW, deviceScaleFactor: 2, colorScheme: theme, acceptDownloads: downloads, reducedMotion: 'no-preference' });
  await ctx.route('**/*', (r) => (new URL(r.request().url()).hostname === '127.0.0.1' || r.request().url().startsWith('data:') || r.request().url().startsWith('blob:') ? r.continue() : r.abort()));
  await ctx.addInitScript(() => {
    // A first visit: no saved theme (the emulated system scheme decides), no
    // diagnostics sent anywhere.
    try { localStorage.setItem('tunlion.telemetry', '0'); } catch {}
  });
  // The backend groups "people near you" by client address, and here every
  // device is 127.0.0.1: the browser says it is on another network (a
  // documentation address, RFC 5737) so the CLI device is reached only by
  // the code, as it would be from a real guest's browser.
  await ctx.setExtraHTTPHeaders({ 'X-Forwarded-For': '192.0.2.10' });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(`pageerror ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console ${m.text()}`); });
  await page.goto(`${BASE}/`, { waitUntil: 'load' });
  await page.getByPlaceholder('WORDS-AND-NUMBER').first().waitFor({ timeout: 20000 });
  await page.evaluate(() => document.fonts && document.fonts.ready);
  await tick(600);
  return { ctx, page, errors };
}

function entry(file, what, page, command, theme, notes, redactions) {
  manifest.push({ file, what, page, device: `browser (Chromium ${VIEW.width}x${VIEW.height} CSS px at 2x, local build of the commit) + CLI device "${DEVICE}" (Linux, scratch HOME)`, commit: SHA, command, redactions, theme, notes });
}

const CODE_NOTE = 'The code shown belongs to a throwaway mesh on a local backend (127.0.0.1) that was stopped after the run; it is dead.';
const NET_NOTE = 'Recorded against a local build of the commit on 127.0.0.1; the browser presents itself to the backend as another network (X-Forwarded-For 192.0.2.10, RFC 5737) so the CLI device is reached only by the code, not listed as nearby.';

// ---- capture 1: the browser receives a file from a CLI device
async function sceneReceive(browser, theme) {
  const dir = path.join(RAW, `receive-${theme}`);
  const src = path.join(W, 'files', 'site-photos.zip');
  fs.mkdirSync(path.dirname(src), { recursive: true });
  if (!fs.existsSync(src)) fs.writeFileSync(src, require('crypto').randomBytes(24 * 1024 * 1024 + 381 * 1024));
  const { ctx, page, errors } = await newPage(browser, theme, { downloads: true });
  const sender = await startCli(`receive-${theme}`, ['send', '--code', src], { cwd: path.dirname(src) });
  const rec = new Recorder(page, dir);
  await rec.start();
  await beat(500);
  await page.getByRole('radio', { name: 'Receive a file' }).first().click();
  await beat(400);
  await page.getByPlaceholder('WORDS-AND-NUMBER').first().click();
  await human(page, sender.code);
  await beat(350);
  await page.getByTestId('code-connect').first().click();
  const save = page.getByRole('button', { name: 'Save', exact: true }).first();
  // The transfer list sits below the fold at 1280x800: once the file's row
  // shows, scroll it into view.
  const listed = await rec.cut(() => waitFor(async () => page.evaluate(() => /Transfers · [1-9]/i.test(document.body.innerText)), 60000));
  if (!listed) throw new Error(`receive ${theme}: no transfer row: ${(await page.evaluate(() => document.body.innerText)).slice(0, 600)}`);
  await page.evaluate(() => {
    const label = [...document.querySelectorAll('body *')].find((e) => e.children.length === 0 && /^Transfers · \d/i.test(e.textContent.trim()));
    // Just far enough that the finished row (name, sender, Save) clears the
    // bottom edge, so the "Received" line in the code box stays in view. The
    // app scrolls an inner container, not the window.
    const need = label.getBoundingClientRect().top + 164 - window.innerHeight;
    let sc = label.parentElement;
    while (sc && !(sc.scrollHeight > sc.clientHeight + 4 && /(auto|scroll)/.test(getComputedStyle(sc).overflowY))) sc = sc.parentElement;
    (sc || window).scrollBy({ top: Math.max(0, need), behavior: 'smooth' });
  });
  const arrived = await waitFor(async () => (await save.count()) > 0 && (await save.isVisible()), 60000);
  if (!arrived) throw new Error(`receive ${theme}: no Save button: ${(await page.evaluate(() => document.body.innerText)).slice(0, 600)}`);
  await tick(900);
  await assertNoPublicIp(page, 'receive');
  const stillA = await still(page, 'browser-receive', theme);
  await beat(900);
  const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 30000 }), save.click()]);
  const saved = path.join(W, `saved-${theme}.zip`);
  await dl.saveAs(saved);
  const ok = fs.statSync(saved).size === fs.statSync(src).size;
  await rec.stop(1.8);
  const exit = await sender.done(30000);
  sender.saveLog();
  const vid = `browser-receive-${theme}.webm`;
  const v = await rec.encode(path.join(PUB, vid));
  say(`video ${vid} ${v.seconds}s from ${v.frames} frames`);
  if (!ok || exit !== 0) throw new Error(`receive ${theme}: saved ${fs.statSync(saved).size} of ${fs.statSync(src).size} B, send exit ${exit}`);
  const cmd = `tunlion send --code site-photos.zip   (on "${DEVICE}"; the browser: Home, Receive a file, the code, Connect, Save)`;
  const pages = 'use-cases/files.html; index.html (Try it in a browser)';
  const red = ['pairing code visible in the code box (dead: throwaway local mesh, backend stopped)'];
  entry(stillA, 'The browser app (nothing installed) with a file from a CLI device arrived, ready to save', pages, cmd, theme,
    'The page is scrolled to the transfer list; the code box is above the fold. ' + NET_NOTE, ['none needed: no code, address or account in frame']);
  entry(vid, `Loop: enter the code, the file arrives, Save (${v.seconds}s, network waits trimmed)`, pages, cmd, theme, CODE_NOTE + ' ' + NET_NOTE + ' Network waits are shortened in the loop; typing is real time.', red);
  if (errors.length) say(`page errors (receive ${theme}): ${errors.join(' | ')}`);
  await ctx.close();
}

// ---- capture 2: a live shell from a temporary-access code
async function sceneShell(browser, theme) {
  const dir = path.join(RAW, `shell-${theme}`);
  const { ctx, page, errors } = await newPage(browser, theme);
  const host = await startCli(`shell-${theme}`, ['add', '--allow', 'shell', '--expires', '30m']);
  const card = page.getByTestId('temporary-access').first();
  const phase = async () => ((await card.count()) ? card.getAttribute('data-phase') : null);
  const rec = new Recorder(page, dir);
  await rec.start();
  await beat(500);
  await page.getByPlaceholder('WORDS-AND-NUMBER').first().click();
  await human(page, host.code);
  await beat(350);
  await page.getByTestId('code-connect').first().click();
  if (!(await rec.cut(() => waitFor(async () => (await phase()) === 'review', 60000)))) throw new Error(`shell ${theme}: no review (phase ${await phase()})`);
  await tick(600);
  await assertNoPublicIp(page, 'shell review');
  const stillR = await still(page, 'browser-shell-review', theme);
  await beat(1400);
  await page.getByTestId('temporary-accept').click();
  if (!(await rec.cut(() => waitFor(async () => (await phase()) === 'active', 30000)))) throw new Error(`shell ${theme}: not active after Accept`);
  await beat(900);
  await page.getByTestId('temporary-open-shell').click();
  const termText = () => page.locator('.xterm-rows').first().innerText().catch(() => '');
  const prompt = await rec.cut(() => waitFor(async () => /[$#%>] *$/m.test(await termText()), 20000));
  if (!prompt) throw new Error(`shell ${theme}: no prompt: ${await termText()}`);
  await page.locator('[data-testid="term-host"]').first().click();
  await beat(600);
  await human(page, 'uname -sm');
  await beat(250);
  await page.keyboard.press('Enter');
  await waitFor(async () => /Linux x86_64/.test(await termText()), 10000);
  await beat(700);
  await human(page, 'ls');
  await beat(250);
  await page.keyboard.press('Enter');
  await waitFor(async () => /notes\.md/.test(await termText()), 10000);
  await tick(300);
  await tick(400);
  await assertNoPublicIp(page, 'shell');
  const stillS = await still(page, 'browser-shell', theme);
  await rec.stop(2.5);
  const tail = (await termText()).trim().split('\n').slice(-6).join(' | ');
  say(`terminal: ${tail}`);
  host.kill();
  await host.done(10000);
  host.saveLog();
  const vid = `browser-shell-${theme}.webm`;
  const v = await rec.encode(path.join(PUB, vid));
  say(`video ${vid} ${v.seconds}s from ${v.frames} frames`);
  const cmd = `tunlion add --allow shell --expires 30m   (on "${DEVICE}"; the browser: Home, the code, Connect, Accept, Open shell; typed: uname -sm, ls)`;
  const pg = 'use-cases/temporary-access.html';
  const red = ['temporary-access code visible in the code box (dead: throwaway local mesh, backend stopped)', 'the shell runs in a scratch HOME with demo files, and its prompt is set to you@studio (the build host name and account do not show)'];
  entry(stillR, 'The browser app reviewing a temporary-access code before accepting: what the code allows and for how long', pg, cmd, theme, CODE_NOTE, red);
  entry(stillS, 'A live shell on the device in the browser app, from a code (uname -sm, ls)', pg, cmd, theme, CODE_NOTE + ' The terminal keeps its own dark palette in both themes.', red);
  entry(vid, `Loop: enter the code, review, Accept, Open shell, type two commands (${v.seconds}s, network waits trimmed)`, pg, cmd, theme, CODE_NOTE + ' Network waits are shortened in the loop; typing is real time.', red);
  if (errors.length) say(`page errors (shell ${theme}): ${errors.join(' | ')}`);
  await ctx.close();
}

(async () => {
  fs.mkdirSync(CLI_HOME, { recursive: true });
  // The shell's HOME: a small demo folder and a neutral prompt.
  const demo = CLI_HOME;
  fs.writeFileSync(path.join(demo, '.bash_profile'), "PS1='you@studio:\\w\\$ '\nHISTFILE=/dev/null\nalias ls='ls --color=auto'\n");
  fs.mkdirSync(path.join(demo, 'renders'), { recursive: true });
  fs.mkdirSync(path.join(demo, 'projects'), { recursive: true });
  fs.writeFileSync(path.join(demo, 'notes.md'), '# studio\n');
  fs.writeFileSync(path.join(demo, 'backup.sh'), '#!/bin/sh\n');
  fs.chmodSync(path.join(demo, 'backup.sh'), 0o755);

  const port = await freePort();
  BASE = `http://127.0.0.1:${port}`;
  const blog = path.join(RAW, 'backend.log');
  track(spawn(PY, ['app.py'], {
    cwd: path.join(APP, 'backend'),
    env: { ...E, PORT: String(port), FIL_ASYNC_MODE: 'eventlet', FIL_SELF_MONKEYPATCH: '1', FIL_CLAIM_LIMIT: '1000000', FIL_ICE_SERVERS: '[]', FIL_TRUSTED_PROXIES: '127.0.0.1/32' },
    stdio: ['ignore', fs.openSync(blog, 'w'), fs.openSync(blog, 'a')],
  }));
  if (!(await waitFor(health, 30000, 300))) throw new Error('backend did not come up: ' + readOr(blog).slice(-800));
  say(`backend ${BASE}; ${spawnSync(BIN, ['--version'], { encoding: 'utf8' }).stdout.trim()}`);

  const browser = await chromium.launch({
    executablePath: CHROME, headless: true, chromiumSandbox: false,
    args: ['--disable-dev-shm-usage', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--hide-scrollbars', '--font-render-hinting=none'],
  });
  for (const theme of THEMES) {
    for (const [name, fn] of [['receive', sceneReceive], ['shell', sceneShell]]) {
      if (!ONLY.includes(name)) continue;
      say(`== ${name} ${theme}`);
      try { await fn(browser, theme); } catch (e) { failures.push(`${name} ${theme}: ${e.message.split('\n')[0]}`); say(`FAIL ${name} ${theme}: ${e.stack}`); }
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(PUB, 'manifest-browser.json'), JSON.stringify(manifest, null, 1) + '\n');
  for (const p of procs) { try { p.kill('SIGTERM'); } catch {} }
  if (failures.length) { console.log(`browser: ${failures.length} capture(s) failed: ${failures.join('; ')}`); process.exit(1); }
  process.exit(0);
})().catch((e) => { console.log(`browser: ${e.message.split('\n')[0]}`); for (const p of procs) { try { p.kill('SIGKILL'); } catch {} } process.exit(1); });
