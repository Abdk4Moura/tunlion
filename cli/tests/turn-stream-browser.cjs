// turn-stream-gates.sh helper: a real headless Chromium on the production
// frontend receives the CLI's offer in a room, saves it, and reports the
// sha256 of the saved bytes and whether the UI showed the relay route badge.
//   node turn-stream-browser.cjs <room-url> <download-path>
// Prints one line: RESULT sha256=<hex> bytes=<n> relay_badge=<bool>
const { chromium } = require('playwright');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// The page is this tree's web app (TSG_FRONTEND_DIST, a production build),
// served under the production origin so it talks to the production API and
// TURN like the deployed app does. Without it the deployed app is tested,
// which is another version than the CLI under test.
const DIST = process.env.TSG_FRONTEND_DIST || '';
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.wasm': 'application/wasm', '.ico': 'image/x-icon', '.woff2': 'font/woff2' };

(async () => {
  const [url, out] = process.argv.slice(2);
  const browser = await chromium.launch({ headless: true });
  // serviceWorkers: 'block': a worker's requests bypass the route below.
  const ctx = await browser.newContext({ acceptDownloads: true, serviceWorkers: 'block' });
  if (DIST) {
    const origin = new URL(url).origin;
    await ctx.route(`${origin}/**`, async (r) => {
      let f = path.join(DIST, decodeURIComponent(new URL(r.request().url()).pathname));
      if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(DIST, 'index.html');
      await r.fulfill({ status: 200, body: fs.readFileSync(f), contentType: TYPES[path.extname(f)] || 'application/octet-stream' });
    });
    console.log('[pw] serving the web app from', DIST);
  }
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.log('[page-error]', String(e).slice(0, 200)));
  await page.goto(url, { waitUntil: 'domcontentloaded' });
  console.log('[pw] app loaded', url);

  // The RELAY badge belongs to the live peer row and goes when the sender
  // disconnects, so watch for it from the start instead of after completion.
  let relayBadge = false;
  const badgeSeen = page
    .getByTestId('route-relay')
    .first()
    .waitFor({ timeout: 300000 })
    .then(() => { relayBadge = true; console.log('[pw] relay badge visible'); })
    .catch(() => {});

  const accept = page.getByRole('button', { name: /^accept$/i }).first();
  await accept.waitFor({ timeout: 120000 });
  console.log('[pw] offer visible, accepting');
  await accept.click();

  const save = page.getByRole('button', { name: /^save$/i }).first();
  await save.waitFor({ timeout: 150000 });
  console.log('[pw] transfer complete');

  // Still connected a moment after completion if it was not seen yet.
  await Promise.race([badgeSeen, new Promise((r) => setTimeout(r, 5000))]);

  const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 30000 }), save.click()]);
  await dl.saveAs(out);
  const buf = fs.readFileSync(out);
  const sha = crypto.createHash('sha256').update(buf).digest('hex');
  console.log(`RESULT sha256=${sha} bytes=${buf.length} relay_badge=${relayBadge}`);
  await browser.close();
  process.exit(0);
})().catch((e) => {
  console.error('[pw] FAILED:', String(e).slice(0, 400));
  process.exit(1);
});
