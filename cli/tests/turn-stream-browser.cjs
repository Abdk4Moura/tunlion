// turn-stream-gates.sh helper: a real headless Chromium on the frontend
// receives the CLI's offer in a room, saves it, and reports the sha256 of the
// saved bytes and whether the UI showed the relay route badge.
//   node turn-stream-browser.cjs <room-url> <download-path>
// Prints one line: RESULT sha256=<hex> bytes=<n> relay_badge=<bool>
//
// TSG_APP_DIST=<dir>   serve this frontend build under the room URL's origin
//                      (the branch under test, not the deployed site); the
//                      API and signaling still go to the production server.
// TSG_FORCE_RESTARTS=<marks>, e.g. "0.4,0.8" or "t2,t16|0.85": restartIce()
//                      the link when the transfer passes each fraction, or N s
//                      after it started moving, or ("tN|F") at whichever comes
//                      first, so a fast transfer cannot finish before the mark
//                      (needs ?test=1 in the room URL, which exposes the live
//                      links). Each is logged as "[pw] forced restartIce at <pct>%".
// TSG_FORCE_RESUME=<at>:<from>, e.g. "0.5:0.25": when the transfer passes
//                      fraction <at>, ask the sender (on the same link) to
//                      stream again from fraction <from>, as the receiver does
//                      after a gap or a short file-end. Logged as
//                      "[pw] forced resume at <pct>% from <bytes>".
// TSG_BROWSER_TRACE=1  the app's own trace log, timestamped, on this log.
// With forced restarts it also prints "[pw] longest silence after the first
// restart: <ms> ms": the longest stretch in which no received byte arrived
// (sampled every 100 ms), from the first forced restart to the end.
const { chromium } = require('playwright');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const TYPES = {
  '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json',
  '.woff2': 'font/woff2', '.wasm': 'application/wasm', '.txt': 'text/plain',
};

async function serveDist(context, origin, dist) {
  await context.route(`${origin}/**`, async (route) => {
    const u = new URL(route.request().url());
    let f = path.join(dist, decodeURIComponent(u.pathname));
    if (!f.startsWith(dist) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(dist, 'index.html');
    await route.fulfill({ status: 200, body: fs.readFileSync(f), contentType: TYPES[path.extname(f)] || 'application/octet-stream' });
  });
}

(async () => {
  const [url, out] = process.argv.slice(2);
  const browser = await chromium.launch({ headless: true });
  // Service workers would answer requests the route below must serve.
  const context = await browser.newContext({ acceptDownloads: true, serviceWorkers: 'block' });
  if (process.env.TSG_APP_DIST) {
    const dist = path.resolve(process.env.TSG_APP_DIST);
    await serveDist(context, new URL(url).origin, dist);
    console.log('[pw] serving the frontend build at', dist);
  }
  const page = await context.newPage();
  page.on('pageerror', (e) => console.log('[page-error]', String(e).slice(0, 200)));
  if (process.env.TSG_BROWSER_TRACE) {
    await page.addInitScript(() => { try { localStorage.setItem('tunlionLog', 'trace') } catch {} });
    page.on('console', (m) => console.log(`[console ${new Date().toISOString().slice(11, 23)}] ${m.type()} ${m.text().slice(0, 400)}`));
  }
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

  // Forced ICE restarts mid-transfer, on the live link, at the given progress.
  const marks = (process.env.TSG_FORCE_RESTARTS || '').split(',').filter(Boolean)
    .map((m) => {
      const [time, frac] = m.split('|');
      if (!time.startsWith('t')) return { frac: Number(time) };
      return frac ? { secs: Number(time.slice(1)), frac: Number(frac), first: true } : { secs: Number(time.slice(1)) };
    });
  let forcing = Promise.resolve();
  let firstRestartAt = 0, lastBytes = -1, lastMoveAt = 0, longestSilence = 0, sampling = true;
  const sampler = (async () => {
    while (sampling && marks.length) {
      const got = await page.evaluate(() => {
        let n = -1;
        for (const l of window.__tunlionTestLinks?.values() || []) {
          for (const t of l.transfers.values()) if (t.direction === 'receive') n = Math.max(n, Math.round((t.progress ?? 0) * (t.size || 0)));
        }
        return n;
      }).catch(() => -1);
      const now = Date.now();
      if (got !== lastBytes) { lastBytes = got; lastMoveAt = now; }
      if (firstRestartAt) longestSilence = Math.max(longestSilence, now - Math.max(lastMoveAt, firstRestartAt));
      await new Promise((r) => setTimeout(r, 100));
    }
  })();
  if (marks.length) {
    forcing = (async () => {
      const moving = () => page.waitForFunction(() => {
        for (const l of window.__tunlionTestLinks?.values() || []) {
          for (const t of l.transfers.values()) if (t.status === 'transferring') return true;
        }
        return false;
      }, null, { timeout: 300000, polling: 100 });
      await moving();
      const since = Date.now();
      for (const mark of marks) {
        if (mark.secs && !mark.first) await new Promise((r) => setTimeout(r, Math.max(0, since + mark.secs * 1000 - Date.now())));
        const at = mark.first ? since + mark.secs * 1000 : 0;
        const pct = await page.waitForFunction(([m, at]) => {
          const due = at > 0 && Date.now() >= at;
          for (const l of window.__tunlionTestLinks?.values() || []) {
            for (const t of l.transfers.values()) {
              if (t.status === 'transferring' && (due || (t.progress ?? 0) >= m)) {
                l.pc.restartIce();
                return Math.round(t.progress * 100);
              }
            }
          }
          return false;
        }, [mark.frac || 0, at], { timeout: 300000, polling: 100 }).then((h) => h.jsonValue());
        if (!firstRestartAt) firstRestartAt = Date.now();
        console.log(`[pw] forced restartIce at ${pct}%`);
      }
    })().catch((e) => console.log('[pw] forced restart not reached:', String(e).slice(0, 160)));
  }

  const resume = (process.env.TSG_FORCE_RESUME || '').split(':').map(Number);
  let resuming = Promise.resolve();
  if (resume.length === 2 && resume[0] > 0) {
    resuming = page.waitForFunction(([at, from]) => {
      for (const l of window.__tunlionTestLinks?.values() || []) {
        for (const t of l.transfers.values()) {
          if (t.direction === 'receive' && t.status === 'transferring' && (t.progress ?? 0) >= at) {
            const offset = Math.floor((t.size || 0) * from)
            l._control({ type: 'file-accept', id: t.id, offset })
            return [Math.round(t.progress * 100), offset]
          }
        }
      }
      return false
    }, resume, { timeout: 300000, polling: 100 }).then((h) => h.jsonValue())
      .then(([pct, off]) => console.log(`[pw] forced resume at ${pct}% from ${off}`))
      .catch((e) => console.log('[pw] forced resume not reached:', String(e).slice(0, 160)));
  }

  const save = page.getByRole('button', { name: /^save$/i }).first();
  await save.waitFor({ timeout: 300000 });
  console.log('[pw] transfer complete');
  sampling = false;
  await sampler;
  if (marks.length) console.log(`[pw] longest silence after the first restart: ${longestSilence} ms`);
  await Promise.race([forcing, new Promise((r) => setTimeout(r, 1000))]);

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
