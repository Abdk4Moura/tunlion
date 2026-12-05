// Send and receive by code between a CLI and the web app, both ways, and the
// version-mismatch behaviour against an older CLI.
//
//   node frontend/tests/code-version.spec.cjs <app-url> <tunlion-bin> <out-dir> [--server <signaling>]
//
// (a) the CLI `send --code`s, the page receives in "Receive a file".
// (b) the page stages a file and creates a code, the CLI `receive`s, and the
//     page clicks "Send here" once the receiver appears.
// Env: ARMS=a|b|a,b; CLI_EXTRA="--relay" (forced TURN); BYPASS_CORS=1 (a
// locally served build that talks to the production API); EXPECT_OLDER=1
// (the CLI is older than the page: (b) must stop, say "older tunlion", and
// send that CLI no identity proof at all). Every wait is bounded.
//
// Evidence for #(this PR) ran the released 0.9.4 binary against this
// branch's build; see the PR body.
const { spawn } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { chromium } = require(require.resolve('playwright', { paths: [process.env.PW_DIR || path.join(__dirname, '..')] }));
const [url, BIN, OUT] = process.argv.slice(2);
const sIdx = process.argv.indexOf('--server');
const SERVER = (sIdx > 0 ? ['--server', process.argv[sIdx + 1]] : []).concat(process.env.CLI_EXTRA ? process.env.CLI_EXTRA.split(' ') : []);
fs.mkdirSync(OUT, { recursive: true });
const W = fs.mkdtempSync(path.join(os.tmpdir(), 'skew-'));
const env = { ...process.env, HOME: path.join(W, 'home'), TUNLION_CONFIG_DIR: path.join(W, 'cfg'), TUNLION_NONINTERACTIVE: '1', TUNLION_LOG: process.env.CLI_LOG || 'debug' };
const drops = (f) => (readOr(f).match(/drop_link\(/g) || []).length;
const ONLY = process.env.ARMS || 'a,b';
fs.mkdirSync(env.HOME, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const readOr = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
async function waitFor(fn, ms, step = 300) { const t0 = Date.now(); while (Date.now() - t0 < ms) { const v = await fn(); if (v) return v; await sleep(step); } return null; }
const results = [];
const rec = (k, pass, d) => { results.push({ k, pass, d }); console.log(`[skew] ${pass ? 'PASS' : 'FAIL'} ${k}: ${d}`); };
(async () => {
  // A locally served build talks to the production API from another origin;
  // CORS would block it, so a local-bundle arm turns web security off.
  const browser = await chromium.launch({ headless: true, args: process.env.BYPASS_CORS ? ['--disable-web-security'] : [] });
  const logs = [];
  async function page(room) {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    await ctx.addInitScript(() => { try { localStorage.setItem('tunlionLog', 'debug') } catch {} });
    const p = await ctx.newPage();
    p.on('console', (m) => logs.push(`${Date.now()} ${m.type()} ${m.text()}`));
    await p.goto(room ? url.replace(/\/?$/, '/') + 'rooms/' + room : url, { waitUntil: 'domcontentloaded' });
    const bundle = await p.evaluate(() => [...document.scripts].map((s) => s.src).filter((s) => /assets\/index-/.test(s)).join(' '));
    return { ctx, p, bundle };
  }
  // (a) CLI sends, the site receives.
  if (ONLY.includes('a')) {
    const file = path.join(W, 'a.bin'); const body = crypto.randomBytes(200 * 1024); fs.writeFileSync(file, body);
    const log = path.join(W, 'a-send.log');
    const cli = spawn(BIN, [...SERVER, 'send', file, '--code', '--timeout', '90'], { env, stdio: ['ignore', fs.openSync(log, 'w'), fs.openSync(log, 'a')] });
    let exit = null; cli.on('exit', (c) => { exit = c; });
    const code = await waitFor(() => (readOr(log).match(/\b([a-z]+(?:-[a-z]+)+-[0-9]{3,5})\b/i) || [])[1], 30000);
    const { ctx, p, bundle } = await page();
    console.log('[skew] bundle', bundle);
    if (!code) { rec('a cli-send site-receive', false, 'no code: ' + readOr(log).slice(-400)); } else {
      await p.getByPlaceholder('WORDS-AND-NUMBER').first().fill(code.toLowerCase());
      await p.getByTestId('code-connect').first().click();
      const outcome = await waitFor(async () => {
        const t = await p.evaluate(() => document.body.innerText);
        if (/didn't match|refused|older tunlion|incompatible|different version/i.test(t)) return 'refused: ' + (t.match(/[^\n]*(didn't match|refused|older tunlion|incompatible|different version)[^\n]*/i) || [''])[0];
        if (exit !== null) return 'cli exit ' + exit;
        return null;
      }, 90000, 500);
      await p.screenshot({ path: path.join(OUT, 'a.png') });
      await waitFor(() => exit !== null, 20000);
      rec('a cli-send site-receive', exit === 0 && !/refused/.test(outcome || ''), `drop_link=${drops(log)}; code ${code}; outcome ${outcome}; cli exit ${exit}; cli tail ${JSON.stringify(readOr(log).replace(/tunlion: [^\n]*\n/g, '').slice(-200))}`);
      fs.copyFileSync(log, path.join(OUT, 'a-send.log'));
    }
    try { cli.kill('SIGTERM'); } catch {}
    await ctx.close();
  }
  // (b) the site sends, the CLI receives.
  if (ONLY.includes('b')) {
    const { ctx, p } = await page();
    // Creating a code needs the signaling connection: wait until online.
    await waitFor(async () => /\bonline\b/.test(await p.evaluate(() => document.body.innerText).catch(() => '')), 20000, 300);
    await sleep(1000);
    const file = path.join(W, 'b.bin'); fs.writeFileSync(file, crypto.randomBytes(150 * 1024));
    await p.locator('input[type=file]').first().setInputFiles(file);
    // Create a code from whichever control is shown: the code box's button
    // (people already here) or the staged card's (nobody here yet).
    const made = await waitFor(async () => {
      for (const b of [p.getByTestId('create-code'), p.getByRole('button', { name: 'Create a code' })]) {
        if (await b.first().isVisible().catch(() => false)) { await b.first().click(); return true; }
      }
      return false;
    }, 20000, 500);
    if (!made) rec('b site-send cli-receive', false, 'no Create a code control');
    const code = await waitFor(async () => { const el = p.getByTestId('room-code'); return (await el.count()) ? (await el.innerText()).trim() : null; }, 30000);
    const dir = path.join(W, 'recv'); fs.mkdirSync(dir, { recursive: true });
    const log = path.join(W, 'b-recv.log');
    let exit = null;
    if (!code) { rec('b site-send cli-receive', false, 'no code shown'); } else {
      const cli = spawn(BIN, [...SERVER, 'receive', code.toLowerCase(), '--no-interactive', '--dir', dir], { env, cwd: dir, stdio: ['ignore', fs.openSync(log, 'w'), fs.openSync(log, 'a')] });
      cli.on('exit', (c) => { exit = c; });
      // The person sends once the receiver appears: "Send here" on its row.
      const sent = await waitFor(async () => {
        const b = p.getByRole('button', { name: /send the picked file to/ }).first();
        if (await b.isVisible().catch(() => false)) { await b.click(); return true; }
        return exit !== null || /runs an? (older|newer) tunlion/i.test(await p.evaluate(() => document.body.innerText).catch(() => ''));
      }, 60000, 500);
      const pageSays = async () => (await p.evaluate(() => document.body.innerText).catch(() => ''))
      const older = await waitFor(async () => exit !== null || fs.readdirSync(dir).some((f) => f === 'b.bin') || /runs an? (older|newer) tunlion/i.test(await pageSays()), 90000, 500);
      await sleep(1500);
      await p.screenshot({ path: path.join(OUT, 'b.png') });
      const got = fs.existsSync(path.join(dir, 'b.bin'));
      if (process.env.EXPECT_OLDER) {
        const said = (await pageSays()).match(/[^\n]*runs an? (older|newer) tunlion[^\n]*/i);
        // Nothing weaker (no proof at all) went to the old CLI: it never logs
        // receiving an identity-expose from this browser.
        const exposes = (readOr(log).match(/identity-expose received/g) || []).length;
        rec('b site-send to an older cli: stopped, says update, sent no proof', !got && !!said && exposes === 0, `said ${JSON.stringify(said && said[0])}; file ${got}; identity-expose frames the cli got ${exposes}; cli exit ${exit}; send clicked ${sent}`);
        fs.copyFileSync(log, path.join(OUT, 'b-recv.log'));
        try { cli.kill('SIGTERM'); } catch {}
        await ctx.close();
        fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(results, null, 1));
        await browser.close();
        process.exit(results.every((r) => r.pass) ? 0 : 1);
      }
      rec('b site-send cli-receive', got, `drop_link=${drops(log)}; code ${code}; file ${got}; cli exit ${exit}; cli tail ${JSON.stringify(readOr(log).replace(/tunlion: [^\n]*\n/g, '').slice(-200))}`);
      fs.copyFileSync(log, path.join(OUT, 'b-recv.log'));
      try { cli.kill('SIGTERM'); } catch {}
    }
    await ctx.close();
  }
  fs.writeFileSync(path.join(OUT, 'console.log'), logs.join('\n'));
  fs.writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(results, null, 1));
  await browser.close();
  process.exit(results.every((r) => r.pass) ? 0 : 1);
})().catch((e) => { console.log('[skew] FATAL', e && e.stack || e); process.exit(2); });
