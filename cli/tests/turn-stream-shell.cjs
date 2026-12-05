// turn-stream-gates.sh helper (C10): a real headless Chromium pairs with a CLI
// by code ("Remember a device"), opens a web shell on it once the CLI has
// granted the shell, and keeps that shell working across forced ICE restarts.
//   node turn-stream-shell.cjs <app-url> <dir> <desktop|phone>
// <dir> is the rendezvous with the gate: the gate writes <dir>/code; this
// writes <dir>/paired once the pairing is remembered, then waits for the
// shell. Prints one line: RESULT shell=<ok|fail> restarts=<n> survived=<n>
// same_session=<bool> relay_badge=<bool>
//
// After the shell answers, it sets a variable in the shell, restarts ICE on
// the live link TSG_SHELL_RESTARTS times (default 2, 6 s apart), and after
// each one runs a command that echoes the variable: the output proves the
// same shell session carried on (a new shell would not have it).
// TSG_APP_DIST and TSG_BROWSER_TRACE as in turn-stream-browser.cjs.
const { chromium, devices } = require('playwright');
const fs = require('fs');
const path = require('path');

const TYPES = {
  '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json',
  '.woff2': 'font/woff2', '.wasm': 'application/wasm', '.txt': 'text/plain',
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFile = async (f, ms) => {
  for (let t = 0; t < ms; t += 250) { if (fs.existsSync(f)) return fs.readFileSync(f, 'utf8').trim(); await sleep(250); }
  throw new Error(`timed out waiting for ${f}`);
};

(async () => {
  const [url, dir, form] = process.argv.slice(2);
  const browser = await chromium.launch({ headless: true });
  const shape = form === 'phone'
    ? { ...devices['Pixel 7'] }
    : { viewport: { width: 1280, height: 800 } };
  const context = await browser.newContext({ ...shape, serviceWorkers: 'block' });
  if (process.env.TSG_APP_DIST) {
    const dist = path.resolve(process.env.TSG_APP_DIST);
    await context.route(`${new URL(url).origin}/**`, async (route) => {
      const u = new URL(route.request().url());
      let f = path.join(dist, decodeURIComponent(u.pathname));
      if (!f.startsWith(dist) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(dist, 'index.html');
      await route.fulfill({ status: 200, body: fs.readFileSync(f), contentType: TYPES[path.extname(f)] || 'application/octet-stream' });
    });
    console.log('[pw] serving the frontend build at', dist);
  }
  const page = await context.newPage();
  page.on('pageerror', (e) => console.log('[page-error]', String(e).slice(0, 200)));
  if (process.env.TSG_BROWSER_TRACE) {
    await page.addInitScript(() => { try { localStorage.setItem('tunlionLog', 'trace') } catch {} });
    page.on('console', (m) => console.log(`[console ${new Date().toISOString().slice(11, 23)}] ${m.type()} ${m.text().slice(0, 400)}`));
  }
  await page.goto(url, { waitUntil: 'domcontentloaded' });
  console.log('[pw] app loaded', url, form);

  let relayBadge = false;
  page.getByTestId('route-relay').first().waitFor({ timeout: 600000 })
    .then(() => { relayBadge = true; console.log('[pw] relay badge visible'); }).catch(() => {});

  // Pair by code, as a remembered device.
  const code = await waitFile(path.join(dir, 'code'), 90000);
  await page.getByRole('radio', { name: /remember a device/i }).click();
  await page.getByPlaceholder('WORDS-AND-NUMBER').first().fill(code);
  await page.getByTestId('code-connect').click();
  console.log('[pw] code submitted');
  const remember = page.getByRole('button', { name: /^remember$/i }).first();
  await remember.waitFor({ timeout: 60000 });
  await remember.click();
  await page.waitForFunction(() => /welcome back/i.test(document.body.innerText), null, { timeout: 30000 });
  fs.writeFileSync(path.join(dir, 'paired'), '1');
  console.log('[pw] paired and remembered');

  // The gate grants the shell and starts `tunlion up`; the shell control
  // appears once the device's link is up and it advertises a terminal.
  const shellBtn = page.getByRole('button', { name: /open a shell on/i }).first();
  await shellBtn.waitFor({ timeout: 120000 });
  await shellBtn.click();
  console.log('[pw] shell opened');
  const rows = page.locator('.xterm-rows').first();
  await rows.waitFor({ timeout: 30000 });
  const termText = async () => (await rows.innerText().catch(() => '')).replace(/ /g, ' ');
  const run = async (cmd, expect, ms = 30000) => {
    await page.getByTestId('term-host').click().catch(() => {});
    await page.keyboard.type(cmd, { delay: 25 });
    await page.keyboard.press('Enter');
    for (let t = 0; t < ms; t += 250) { if ((await termText()).includes(expect)) return true; await sleep(250); }
    return false;
  };
  const token = Math.random().toString(36).slice(2, 8);
  const first = await run(`TSG_SESSION=${token}; echo READY_$((6*7))`, 'READY_42');
  console.log('[pw] shell answered:', first);
  if (!first) { console.log('[pw] terminal:', (await termText()).slice(-400)); }

  const n = Number(process.env.TSG_SHELL_RESTARTS || 2);
  let restarts = 0, survived = 0, same = first;
  for (let i = 1; first && i <= n; i++) {
    await sleep(6000);
    const did = await page.evaluate(() => {
      for (const l of window.__tunlionTestLinks?.values() || []) {
        if (l._ptySid != null) { l.pc.restartIce(); return true }
      }
      return false;
    });
    if (!did) { console.log('[pw] no shell link to restart'); break; }
    restarts++;
    console.log(`[pw] forced restartIce ${i} with the shell open`);
    await sleep(1500);
    const ok = await run(`echo AFTER${i}_$TSG_SESSION`, `AFTER${i}_${token}`, 45000);
    console.log(`[pw] shell after restart ${i}:`, ok);
    if (ok) survived++; else { same = false; console.log('[pw] terminal:', (await termText()).slice(-400)); break; }
  }
  await page.screenshot({ path: path.join(dir, `shell-${form}.png`) }).catch(() => {});
  const ok = first && survived === n;
  console.log(`RESULT shell=${ok ? 'ok' : 'fail'} restarts=${restarts} survived=${survived} same_session=${same && ok} relay_badge=${relayBadge}`);
  await browser.close();
  process.exit(0);
})().catch((e) => {
  console.error('[pw] FAILED:', String(e).slice(0, 400));
  console.log('RESULT shell=fail restarts=0 survived=0 same_session=false relay_badge=false');
  process.exit(1);
});
