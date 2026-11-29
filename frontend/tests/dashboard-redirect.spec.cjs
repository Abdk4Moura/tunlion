// Dashboard redirect page gate: on macOS and Windows, `tunlion dashboard`
// hands its sign-in link to the browser inside an owner-only page
// (api_types::redirect_page) and opens the page's file path. This opens the
// committed fixture of that page (cli/tests/fixtures/dashboard-redirect.html,
// pinned to redirect_page's output by a Rust test) from file:// in Chromium
// and WebKit, and FAILS unless each lands on the 127.0.0.1 link with its
// fragment (the secret) intact, where the page can read it.
//
//   node frontend/tests/dashboard-redirect.spec.cjs

const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { chromium, webkit } = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));

const FIXTURE = path.resolve(__dirname, '..', '..', 'cli', 'tests', 'fixtures', 'dashboard-redirect.html');
const SECRET = 'ab'.repeat(32);

function fail(msg) { console.error('[dashboard-redirect] FAIL:', msg); process.exit(1); }

(async () => {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<!doctype html><title>dashboard</title><p id="h"></p><script>document.getElementById("h").textContent = location.hash</script>');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-redirect-'));
  fs.chmodSync(dir, 0o700);
  const page = path.join(dir, 'dashboard-test.html');
  const html = fs.readFileSync(FIXTURE, 'utf8').split('{{PORT}}').join(String(port)).split('{{SECRET}}').join(SECRET);
  fs.writeFileSync(page, html, { mode: 0o600 });
  for (const [name, engine] of [['chromium', chromium], ['webkit', webkit]]) {
    const b = await engine.launch({ headless: true });
    const p = await b.newPage();
    // The page leaves for the link as it loads, so goto may report an
    // interrupted navigation: that is the page working.
    await p.goto('file://' + page, { waitUntil: 'commit' }).catch(() => {});
    await p.waitForURL((u) => u.host === `127.0.0.1:${port}`, { timeout: 15000 }).catch(() => {});
    const url = p.url();
    const hash = await p.locator('#h').textContent().catch(() => null);
    await b.close();
    if (!url.startsWith(`http://127.0.0.1:${port}/`)) fail(`${name} did not follow the page to the link (at ${url})`);
    if (hash !== `#k=${SECRET}`) fail(`${name} lost the fragment: the page saw "${hash}"`);
    console.log(`[dashboard-redirect] ok: ${name} followed the file:// page to the link, fragment intact`);
  }
  fs.rmSync(dir, { recursive: true, force: true });
  srv.close();
  console.log('[dashboard-redirect] PASS');
})().catch((e) => fail(e.stack || String(e)));
