// The link key exchange in a real browser against a real CLI, at desktop and
// phone widths, over the real Flask relay and the built same-origin app.
//
//   allowed: a current CLI sends by code, the tab receives; the file arrives,
//            and the CLI's trace shows the channel keyed before any data.
//   denied:  a CLI without the exchange (TUNLION_CLASSICAL_BIN) sends by code;
//            the tab refuses the link, shows why on the peer tile, and
//            receives nothing.
//
//   TUNLION_BIN=... TUNLION_CLASSICAL_BIN=... CK_OUT=dir node frontend/tests/channel-kex.spec.cjs
//
// Without TUNLION_CLASSICAL_BIN only the allowed arm runs, and the run says so.

const { spawn } = require('child_process');
const crypto = require('crypto');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const playwright = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));
const { chromium, devices } = playwright;

const ROOT = path.resolve(__dirname, '..', '..');
const BACKEND = path.join(ROOT, 'backend');
const PY = process.env.TUNLION_TEST_VENV || 'python3';
const BIN = process.env.TUNLION_BIN || 'tunlion';
const CLASSICAL = process.env.TUNLION_CLASSICAL_BIN || '';
const PORT = Number(process.env.CK_PORT || 8297);
const BASE = `http://127.0.0.1:${PORT}`;
const W = fs.mkdtempSync(path.join(os.tmpdir(), 'ck-'));
const OUT = process.env.CK_OUT || W;
fs.mkdirSync(OUT, { recursive: true });
const REFUSAL = /without the ML-KEM-768 link key exchange; update both devices/;

const procs = [];
let backendLog = '';
let failed = false;
const note = (m) => console.log('[channel-kex]', m);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const readOr = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
function check(ok, what) { note(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failed = true; return ok; }
function cleanup() { for (const p of procs) { try { p.kill('SIGKILL'); } catch {} } }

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

// A CLI `send --code` in a pty; resolves with its code once printed.
async function cliSend(bin, tag) {
  const dir = path.join(W, tag);
  fs.mkdirSync(path.join(dir, 'home'), { recursive: true });
  const file = path.join(dir, 'payload.bin');
  fs.writeFileSync(file, crypto.randomBytes(300000));
  const env = { ...process.env, HOME: path.join(dir, 'home'), TUNLION_CONFIG_DIR: path.join(dir, 'cfg'), TUNLION_NO_DAEMON: '1', TUNLION_LOG: 'trace' };
  const log = path.join(dir, 'send.log');
  const p = spawn(PY, [path.join(__dirname, 'ptydrive.py'), log, path.join(dir, 'code'), '--', bin, 'send', file, '--code', '--server', BASE], { env, stdio: 'ignore' });
  procs.push(p);
  let exit = null;
  p.on('exit', (c) => { exit = c; });
  let code = '';
  for (let i = 0; i < 150 && !code; i++) { code = readOr(path.join(dir, 'code')).trim(); await sleep(200); }
  return { code, file, log, exit: () => exit, proc: p };
}

async function arm(kind, width) {
  const bin = kind === 'allowed' ? BIN : CLASSICAL;
  const tag = `${kind}-${width}`;
  note(`== ${tag}`);
  const s = await cliSend(bin, tag);
  if (!check(!!s.code, `${tag}: the CLI printed a code`)) return;
  const browser = await chromium.launch({ headless: true, args: ['--disable-features=WebRtcHideLocalIpsWithMdns'] });
  const opts = width === 'phone' ? { ...devices['Pixel 7'] } : { viewport: { width: 1280, height: 860 } };
  const ctx = await browser.newContext({ ...opts, acceptDownloads: true, serviceWorkers: 'block' });
  await ctx.addInitScript(() => { try { localStorage.setItem('tunlionLog', 'debug') } catch {} });
  const page = await ctx.newPage();
  const logs = [];
  page.on('console', (m) => logs.push(`${m.type()} ${m.text()}`));
  try {
    await page.goto(`${BASE}/`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('radio', { name: 'Receive a file' }).first().click();
    await page.getByLabel('Enter a code').fill(s.code);
    await page.getByRole('button', { name: 'Connect', exact: true }).click();
    if (kind === 'allowed') {
      const t0 = Date.now();
      let done = false;
      while (Date.now() - t0 < 45000 && !done) {
        done = /payload\.bin[\s\S]*(done|complete)/i.test(await page.innerText('body'));
        if (!done) await sleep(500);
      }
      await page.screenshot({ path: path.join(OUT, `${tag}.png`) });
      check(done, `${tag}: the transfer shows done in the page`);
      if (done) {
        const dl = page.waitForEvent('download', { timeout: 15000 });
        await page.getByRole('button', { name: /^Save$/ }).last().click();
        const to = path.join(OUT, `${tag}.bin`);
        await (await dl).saveAs(to);
        check(sha(to) === sha(s.file), `${tag}: the saved file matches the sender's sha256`);
      }
      for (let i = 0; i < 50 && s.exit() === null; i++) await sleep(200);
      const out = readOr(s.log);
      const keyed = out.indexOf('CHANNEL-KEYED');
      check(keyed >= 0, `${tag}: the CLI keyed the channel (CHANNEL-KEYED)`);
      check(!REFUSAL.test(out), `${tag}: nothing was refused`);
    } else {
      const refusal = page.getByTestId('peer-refusal').first();
      const seen = await refusal.waitFor({ timeout: 45000 }).then(() => true, () => false);
      await page.screenshot({ path: path.join(OUT, `${tag}.png`) });
      check(seen && REFUSAL.test(await refusal.innerText()), `${tag}: the peer tile says why the link was refused`);
      const tile = await page.getByTestId('peer-tile').first().getAttribute('aria-label').catch(() => '');
      check(/refused/.test(tile || ''), `${tag}: the tile's status reads refused (${tile})`);
      check(!/payload\.bin/.test(await page.innerText('body')), `${tag}: no transfer reached the page`);
      check(logs.some((l) => /link refused/.test(l)), `${tag}: the page logged the refusal`);
      // A refused link carries nothing, so the sender cannot have finished.
      check(s.exit() !== 0, `${tag}: the classical sender did not report a delivery (exit ${s.exit()})`);
    }
  } finally {
    fs.writeFileSync(path.join(OUT, `${tag}-console.txt`), logs.join('\n'));
    fs.copyFileSync(s.log, path.join(OUT, `${tag}-cli.log`));
    try { s.proc.kill('SIGKILL'); } catch {}
    await browser.close();
  }
}

(async () => {
  const be = spawn(PY, ['app.py'], { cwd: BACKEND, env: { ...process.env, PORT: String(PORT), FIL_ASYNC_MODE: 'threading', FIL_CLAIM_LIMIT: '1000000', FIL_SECRET: 'ck', FIL_PING_TIMEOUT: '120', FIL_PING_INTERVAL: '25' }, stdio: ['ignore', 'pipe', 'pipe'] });
  procs.push(be);
  be.stdout.on('data', (d) => { backendLog += d; });
  be.stderr.on('data', (d) => { backendLog += d; });
  if (!(await waitHealth(20000))) { console.error('relay never healthy\n' + backendLog.slice(-1500)); cleanup(); process.exit(1); }
  for (const width of ['desktop', 'phone']) {
    await arm('allowed', width);
    if (CLASSICAL) await arm('denied', width);
  }
  if (!CLASSICAL) note('TUNLION_CLASSICAL_BIN not set: the denied arm did not run');
  cleanup();
  if (failed) { console.error('[channel-kex] FAIL'); process.exit(1); }
  note('PASS');
  process.exit(0);
})().catch((e) => { console.error(e); cleanup(); process.exit(1); });
