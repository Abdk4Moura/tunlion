// Tray UI gate: the BUILT tray bundle (frontend/dist-tray) in a real Chromium
// at a fixed popover size (340 x 640), against a stand-in API that keeps the
// dashboard's rules (one-time secret traded for a session cookie). The window
// it opens is the built dashboard (cli/dashboard-dist). It FAILS when:
//   1. the secret in the #fragment does not sign in or stays in the address bar;
//   2. the header does not count online devices, or more than 6 devices are
//      listed without the "All N devices and people" row;
//   3. Accept does not send approve with the ask's id, capability and the
//      window it asked for (1h when it named none), or
//      Decline does not send deny with its id;
//   4. Details does not open the window on Asks, or a device row does not
//      open that device's page;
//   5. Ending soon is missing; Extend on an invited device acts before saying
//      "Extends all of <guest>'s access to <date>", or sends anything but the
//      dashboard's extend (device, capability, minutes to 7 days past the
//      end); an extend refused as ended does not say "This invitation has
//      ended; send a new code."; an ended row still offers Extend; an extend
//      refused because there is no access (never granted, or denied) does not
//      say "<name> has no access to extend; grant it first.", or a row with no
//      access still offers Extend;
//   6. a code does not pass through asking, shown, waiting and done, or the
//      code is still in the page after "Copy and hide";
//   7. Send a file offers an enabled file choice (the API has no send), or
//      does not give the exact command for the device picked;
//   8. a stopped daemon does not show the stopped state;
//   9. the page scrolls sideways at 340 px, or any view shows an em dash;
//  10. under reduced motion the pulse or knock still animates, or an element
//      carries both;
//  11. an injected transport (window.__TUNLION_TRANSPORT__) is not used in
//      place of fetch.
//
//   node frontend/node_modules/.bin/vite build --config frontend/vite.tray.config.js  (in frontend/)
//   node frontend/tests/tray-ui.spec.cjs
// Screenshots go to TRAY_SHOTS (default frontend/tests/.tray-shots).

const http = require('http');
const fs = require('fs');
const path = require('path');
const { chromium } = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));

const ROOT = path.resolve(__dirname, '..', '..');
const TRAY = path.join(ROOT, 'frontend', 'dist-tray');
const DASH = path.join(ROOT, 'cli', 'dashboard-dist');
const SHOT_DIR = process.env.TRAY_SHOTS || path.join(__dirname, '.tray-shots');
const SECRET = 'cd'.repeat(32);
const NOW = Math.floor(Date.now() / 1000);

function fail(msg) { console.error('[tray-ui] FAIL:', msg); process.exit(1); }
function ok(msg) { console.log('[tray-ui] ok:', msg); }

function seed(extra = 0) {
  const devices = [
    { name: 'web-vps', state: 'active', online: true, status: 'online', lastSeen: NOW - 5, caps: ['shell', 'transfer'], route: null },
    { name: 'jane-phone', state: 'active', online: false, status: 'offline', lastSeen: NOW - 3600, caps: ['transfer'] },
    { name: 'old-phone', state: 'revoked', online: false, status: 'offline', lastSeen: NOW - 40 * 86400, caps: [] },
    { name: 'nas', state: 'active', online: true, status: 'online', lastSeen: NOW - 5, caps: ['transfer'], route: 'lan' },
  ];
  const perms = [
    { name: 'web-vps', tier: 'FLEET', caveats: [], caps: [{ action: 'shell', resource: 'self', source: 'grant', valid_until: null, effective: true }, { action: 'transfer', resource: 'self', source: 'fleet default', valid_until: null, effective: true }] },
    { name: 'jane-phone', tier: 'EXTERNAL', caveats: [], caps: [{ action: 'transfer', resource: 'self', source: 'enrolment ceiling', valid_until: NOW + 2 * 86400, effective: true }] },
    { name: 'old-phone', tier: 'EXTERNAL', caveats: [], caps: [] },
    { name: 'nas', tier: 'FLEET', caveats: [], caps: [{ action: 'transfer', resource: 'self', source: 'fleet default', valid_until: null, effective: true }] },
  ];
  for (let i = 0; i < extra; i++) {
    devices.push({ name: `box-${i}`, state: 'active', online: false, status: 'offline', lastSeen: NOW - (i + 2) * 86400, caps: ['transfer'] });
    perms.push({ name: `box-${i}`, tier: 'FLEET', caveats: [], caps: [{ action: 'transfer', resource: 'self', source: 'fleet default', valid_until: null, effective: true }] });
  }
  return {
    ok: true, now: NOW,
    me: { name: 'laptop', owner: true, identity: true },
    daemon: { running: true, answering: true },
    devices, perms, ladder: [], invitations: [],
    requests: [{ id: 7, peer: 'jane-phone', capability: 'shell', ago: '3m ago', wants: '3d' }, { id: 9, peer: 'web-vps', capability: 'mount', ago: '1h ago' }],
    history: [],
  };
}

function startServer() {
  const state = { used: false, token: 'tok' + Math.random().toString(36).slice(2), data: seed(), acts: [], api: 0, code: null };
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
  const srv = http.createServer((req, res) => {
    const send = (code, body, extra = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...extra }); res.end(JSON.stringify(body)); };
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const url = req.url.split('?')[0];
      if (req.method === 'GET' && !url.startsWith('/api/')) {
        const tray = url.startsWith('/tray');
        const f = url === '/' ? 'dashboard.html' : url.slice(1);
        const p = path.join(tray ? TRAY : DASH, path.basename(f));
        if (!fs.existsSync(p)) { res.writeHead(404); return res.end(); }
        res.writeHead(200, { 'Content-Type': types[path.extname(p)] || 'application/octet-stream', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" });
        return res.end(fs.readFileSync(p));
      }
      state.api++;
      if (url === '/api/session') {
        const s = (JSON.parse(body || '{}').secret) || '';
        if (state.used || s !== SECRET) return send(401, { ok: false, error: 'This link was already used.' });
        state.used = true;
        return send(200, { ok: true }, { 'Set-Cookie': `tl_dash=${state.token}; HttpOnly; SameSite=Strict; Path=/` });
      }
      if (!(req.headers.cookie || '').includes(`tl_dash=${state.token}`)) return send(401, { ok: false, error: 'Not signed in.' });
      if (url === '/api/state') return send(200, state.data);
      if (url === '/api/act') {
        const a = JSON.parse(body); state.acts.push(a);
        if (a.verb === 'approve' || a.verb === 'deny') state.data.requests = state.data.requests.filter((r) => r.id !== a.id);
        if (a.verb === 'extend' && state.noAccessNext) {
          // The CLI's refusal for a capability that is denied or not granted,
          // and the state the next refresh then shows (no effective access).
          state.noAccessNext = false;
          for (const p of state.data.perms) if (p.name === a.device) for (const c of p.caps) c.effective = false;
          for (const d of state.data.devices) if (d.name === a.device) { d.caps = []; d.accessUntil = NOW + 2 * 86400; }
          return send(200, { ok: false, exit: 2, message: `Error: ${a.device} has no ${a.cap} access to extend; grant it first` });
        }
        if (a.verb === 'extend' && state.endedNext) {
          // What the CLI says for an invitation that has run out, and the
          // state the next refresh then shows.
          state.endedNext = false;
          for (const p of state.data.perms) if (p.name === a.device) for (const c of p.caps) c.valid_until = NOW - 60;
          return send(200, { ok: false, exit: 4, message: `Error: this invitation has ended; send a new code ('${a.device}''s access ended). A new end cannot bring it back` });
        }
        return send(200, { ok: true, exit: 0, message: '' });
      }
      if (url === '/api/code' && req.method === 'POST') {
        const a = JSON.parse(body);
        state.acts.push({ verb: 'code', ...a });
        state.code = { name: a.name, kind: a.kind, code: 'amber-otter-4821', done: null };
        return setTimeout(() => send(200, { ok: true, code: state.code.code, name: a.name, qr: null }), 900);
      }
      if (url === '/api/code') {
        const c = state.code;
        if (!c) return send(200, { ok: true, active: false });
        return send(200, { ok: true, active: !c.done, name: c.name, kind: c.kind, code: c.code, qr: null, done: c.done });
      }
      if (url === '/api/code/cancel') { if (state.code) state.code.done = { ok: false, exit: 130, message: 'Cancelled.' }; return send(200, { ok: true }); }
      send(404, { ok: false });
    });
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({ srv, state, port: srv.address().port })));
}

(async () => {
  for (const f of ['tray.html', 'tray.js', 'tray.css']) if (!fs.existsSync(path.join(TRAY, f))) fail(`frontend/dist-tray/${f} missing: build it with vite.tray.config.js`);
  fs.mkdirSync(SHOT_DIR, { recursive: true });
  const { srv, state, port } = await startServer();
  const base = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({ headless: true, ...(process.env.TUNLION_CHROMIUM ? { executablePath: process.env.TUNLION_CHROMIUM } : {}) });
  const errs = [];
  const VIEW = { width: 340, height: 640 };

  const ctx = await browser.newContext({ viewport: VIEW, colorScheme: 'light' });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base });
  const p = await ctx.newPage();
  p.on('pageerror', (e) => errs.push(String(e)));
  const shot = (n, pg = p) => pg.screenshot({ path: path.join(SHOT_DIR, `tray-${n}.png`) });
  const clean = async (where, pg = p) => {
    const t = await pg.evaluate(() => document.body.innerText);
    if (/[\u2014\u2013]/.test(t)) fail(`em or en dash on ${where}`);
    const w = await pg.evaluate(() => { const e = document.querySelector('[data-testid=tray]'); return { sw: e.scrollWidth, cw: e.clientWidth, dw: document.documentElement.scrollWidth, vw: window.innerWidth }; });
    if (w.sw > w.cw + 1 || w.dw > w.vw + 1) fail(`${where} scrolls sideways at 340 px: ${JSON.stringify(w)}`);
  };

  // 1. sign in
  await p.goto(`${base}/tray.html#k=${SECRET}`);
  await p.getByTestId('tray-main').waitFor({ timeout: 15000 });
  if (p.url().includes('#')) fail(`the secret is still in the address bar: ${p.url()}`);
  ok('signed in with the fragment secret; address bar cleared');

  // 2. header and devices
  const count = await p.getByTestId('online-count').innerText();
  // Your own devices only (web-vps and nas): jane-phone is someone else's.
  if (count !== '2 of 2 online') fail(`online count "${count}"`);
  if ((await p.getByTestId('tray-device').count()) !== 3) fail('devices list wrong length');
  if (await p.getByTestId('tray-all-devices').count()) fail('"All devices" row with only 3 devices');
  const firstDev = await p.getByTestId('tray-device').first().innerText();
  if (!/web-vps|nas/.test(firstDev)) fail(`online devices are not listed first: ${firstDev}`);
  if (!(await p.getByTestId('tray-device').filter({ hasText: 'nas' }).getByText('local network').count())) fail('a LAN route is not shown');
  await shot('main-light'); await clean('main');
  ok('header counts 2 of 2 of your devices online; online first; LAN route shown');

  // 5. ending soon, extend
  const soon = p.getByTestId('ending-soon');
  if (!(await soon.getByText('jane-phone').count())) fail('Ending soon does not list jane-phone');
  ok('Ending soon lists jane-phone');

  // 3. accept and decline. The length shown is what Accept sends (#881):
  // the asked 3 days here, 1 hour for an ask that named none.
  const lens = await p.getByTestId('tray-length').evaluateAll((ss) => ss.map((e) => e.value));
  if (lens.join('|') !== '3d|1h') fail(`the lengths shown are ${lens.join('|')}`);
  if (await p.getByText(/Accept allows it for 1 day/).count()) fail('the footer still says Accept allows 1 day');
  await p.getByTestId('tray-accept').first().click();
  await p.getByTestId('tray-status').waitFor();
  const ap = state.acts.find((a) => a.verb === 'approve');
  if (!ap || ap.id !== 7 || ap.cap !== 'shell' || ap.for !== '3d') fail(`approve sent ${JSON.stringify(ap)}`);
  if (!(await p.getByTestId('tray-status').getByText(/Applied on laptop/).count())) fail('Accept did not say it applied');
  await shot('accepted');
  await p.getByTestId('tray-decline').first().click();
  await p.waitForTimeout(300);
  const dn = state.acts.find((a) => a.verb === 'deny');
  if (!dn || dn.id !== 9 || Object.keys(dn).length !== 2) fail(`deny sent ${JSON.stringify(dn)}`);
  if (!(await p.getByText('Declined. Nothing changed.').count())) fail('Decline did not say nothing changed');
  if (await p.getByTestId('asks').count()) fail('answered asks are still listed');
  ok('Accept sends approve {id, cap, the asked 3d}; Decline sends deny {id}');

  // 5b. extend (after the asks, so its status line is not mistaken for theirs)
  const ext = p.getByTestId('tray-extend').first();
  if (await ext.isDisabled()) fail('Extend 7 days is disabled');
  const extBefore = state.acts.length;
  await ext.click();
  const confirm = p.getByTestId('tray-extend-confirm');
  await confirm.waitFor({ timeout: 3000 });
  const said = await confirm.innerText();
  if (!/Extends all of jane-phone's access to \S/.test(said)) fail(`an invited device's extend does not say what it moves first: ${said}`);
  if (state.acts.length !== extBefore) fail('Extend acted before saying what it extends');
  await shot('extend-confirm'); await clean('extend-confirm');
  await p.getByTestId('tray-extend-cancel').click();
  if (await confirm.count()) fail('Cancel left the extend line up');
  if (state.acts.length !== extBefore) fail('Cancel sent something');
  await p.getByTestId('tray-extend').first().click();
  await p.getByTestId('tray-extend-go').click();
  await p.getByTestId('tray-status').getByText(/now ends/).waitFor({ timeout: 5000 });
  const ex = state.acts.find((a) => a.verb === 'extend');
  const want = Math.ceil((NOW + 2 * 86400 + 7 * 86400 - NOW) / 60);
  const got = ex && /^\d+m$/.test(ex.for) ? parseInt(ex.for, 10) : NaN;
  if (!ex || ex.device !== 'jane-phone' || ex.cap !== 'transfer' || !(Math.abs(got - want) <= 2) || Object.keys(ex).length !== 4) fail(`extend sent ${JSON.stringify(ex)}, want ~${want}m`);
  await shot('extended');
  // Access denied in the meantime (a revoke): refused, said plainly, and the
  // row stops offering Extend.
  state.noAccessNext = true;
  await p.getByTestId('tray-extend').first().click();
  await p.getByTestId('tray-extend-go').click();
  await p.getByTestId('tray-status').getByText('jane-phone has no transfer access to extend; grant it first.').waitFor({ timeout: 5000 });
  await p.getByTestId('tray-no-access').getByText('jane-phone has no access to extend; grant it first.').waitFor({ timeout: 5000 });
  if (await p.getByTestId('tray-soon').filter({ hasText: 'jane-phone' }).getByTestId('tray-extend').count()) fail('a row with no access still offers Extend');
  await shot('extend-no-access'); await clean('extend-no-access');
  // Access back, for the ended case below.
  for (const q of state.data.perms) if (q.name === 'jane-phone') for (const c of q.caps) c.effective = true;
  for (const d of state.data.devices) if (d.name === 'jane-phone') { d.caps = ['transfer']; delete d.accessUntil; }
  await p.reload();
  await p.getByTestId('tray-extend').first().waitFor({ timeout: 10000 });
  // An invitation that ran out in the meantime: refused, said plainly, and
  // the row stops offering Extend.
  state.endedNext = true;
  await p.getByTestId('tray-extend').first().click();
  await p.getByTestId('tray-extend-go').click();
  await p.getByTestId('tray-status').getByText('This invitation has ended; send a new code.').waitFor({ timeout: 5000 });
  await p.getByTestId('tray-ended').waitFor({ timeout: 5000 });
  if (await p.getByTestId('tray-soon').filter({ hasText: 'jane-phone' }).getByTestId('tray-extend').count()) fail('an ended invitation still offers Extend');
  await shot('extend-ended'); await clean('extend-ended');
  ok('Extend says what it moves, sends extend for 7 days past the end; no access and an ended invitation each say why and drop Extend');

  // 4. details and device rows open the window
  state.data.requests = [{ id: 11, peer: 'nas', capability: 'shell', ago: 'now' }];
  await p.reload(); await p.getByTestId('tray-details').waitFor();
  await shot('ask-waiting');
  const [win] = await Promise.all([ctx.waitForEvent('page'), p.getByTestId('tray-details').click()]);
  await win.getByRole('heading', { name: 'Asks', exact: true }).waitFor({ timeout: 15000 });
  ok('Details opens the window on Asks');
  await Promise.all([win.waitForEvent('framenavigated').catch(() => {}), p.getByTestId('tray-device').filter({ hasText: 'web-vps' }).click()]);
  await win.getByRole('heading', { name: 'web-vps', exact: true }).waitFor({ timeout: 15000 });
  ok('a device row moves the same window to that device');
  await win.close();

  // 2b. more than 6 devices
  state.data = seed(5);
  await p.reload(); await p.getByTestId('tray-main').waitFor();
  if ((await p.getByTestId('tray-device').count()) !== 6) fail('more than 6 devices listed');
  if (!(await p.getByTestId('tray-all-devices').getByText('All 8 devices and people…').count())) fail('no "All 8 devices and people" row');
  await shot('main-many'); await clean('main (many)');
  ok('6 devices, then "All 8 devices and people…"');

  // 2c. nothing known about who is online (the daemon is not answering, or a
  // joined device holds only roster devices): the count says how many, never
  // "2 of 2 online".
  state.data = seed();
  for (const d of state.data.devices) { d.online = null; d.status = null; }
  await p.reload(); await p.getByTestId('tray-main').waitFor();
  const unknown = await p.getByTestId('online-count').innerText();
  if (unknown !== '2 devices') fail(`with online unknown the header says "${unknown}", want "2 devices"`);
  ok('online unknown: the header says "2 devices", not "2 of 2 online"');
  state.data = seed();
  state.data.requests = [];

  // 6. code phases
  await p.reload(); await p.getByTestId('go-code').click();
  const phase = () => p.getByTestId('tray-code').getAttribute('data-phase');
  if ((await phase()) !== 'pick') fail('Make a code does not start at the kinds');
  if (!(await p.getByTestId('kind-more').getByText('More options…').count())) fail('no More options');
  await shot('code-pick'); await clean('code kinds');
  await p.getByTestId('kind-person').click();
  await p.getByTestId('code-name').fill('dana');
  await p.getByTestId('make-code').click();
  await p.getByTestId('code-asking').waitFor();
  await shot('code-asking');
  await p.getByTestId('code-words').waitFor();
  if ((await p.getByTestId('code-words').innerText()) !== 'amber-otter-4821') fail('the code is not shown');
  if (!(await p.getByTestId('plain-line').innerText()).startsWith('remembered · dana can use laptop for: files')) fail('the plain line is wrong');
  await shot('code-shown'); await clean('code shown');
  await p.getByTestId('copy-hide').click();
  await p.getByTestId('code-waiting').waitFor();
  if ((await p.evaluate(() => document.body.innerText)).includes('amber-otter-4821')) fail('the code is still in the page after Copy and hide');
  const clip = await p.evaluate(() => navigator.clipboard.readText()).catch(() => '');
  if (clip !== 'amber-otter-4821') fail(`clipboard holds "${clip}"`);
  await shot('code-waiting');
  await p.getByRole('button', { name: 'Back' }).count().then((n) => { if (n) fail('Back is offered while a code waits'); });
  // the main view shows the pending code with the pulse
  const sent = state.acts.find((a) => a.verb === 'code');
  if (!sent || sent.kind !== 'person' || sent.name !== 'dana') fail(`code sent ${JSON.stringify(sent)}`);
  state.code.done = { ok: true, exit: 0, message: '' };
  await p.getByTestId('applied').waitFor({ timeout: 5000 });
  if ((await phase()) !== 'done') fail('the code did not reach done');
  await shot('code-done'); await clean('code done');
  await p.getByTestId('code-done').click();
  await p.getByTestId('tray-main').waitFor();
  ok('a code goes asking > shown > waiting (hidden, copied) > done');

  // 6b. a waiting code shows on the main view with the pulse; cancel ends it
  state.code = null;
  await p.getByTestId('go-code').click();
  await p.getByTestId('kind-device').click();
  await p.getByTestId('code-name').fill('phone');
  await p.getByTestId('make-code').click();
  await p.getByTestId('copy-hide').click();
  await p.getByTestId('code-waiting').waitFor();
  await p.reload(); await p.getByTestId('tray-main').waitFor();
  await p.getByTestId('code-pending').waitFor({ timeout: 5000 });
  await shot('main-code-pending');
  await p.getByTestId('go-code').click();
  await p.getByTestId('cancel-code').click();
  await p.waitForTimeout(200);
  if ((await phase()) !== 'pick') fail('Cancel code did not return to the kinds');
  ok('an open code survives a reload as "waiting"; Cancel code ends it');
  await p.getByRole('button', { name: 'Back' }).click();

  // 7. send a file
  await p.getByTestId('go-send').click();
  if (!(await p.getByTestId('choose-file').isDisabled())) fail('Choose a file is enabled, but the API has no send');
  await p.getByTestId('send-device').filter({ hasText: 'web-vps' }).click();
  const cmd = await p.getByTestId('send-command').locator('code').innerText();
  if (cmd !== 'tunlion send <file> --to web-vps') fail(`send command "${cmd}"`);
  await shot('send'); await clean('send');
  ok('Send a file: choice disabled, exact command for the device picked');
  await p.getByRole('button', { name: 'Back' }).click();

  // 9a. a notification's body click: the popover focuses that ask and
  // offers a length (1 hour, today, 7 days, 30 days; never "no end"), in
  // light and dark, narrow and wide.
  for (const [mode, width] of [['light', 300], ['dark', 480]]) {
    const fctx = await browser.newContext({ viewport: { width, height: 640 }, colorScheme: mode });
    await fctx.addCookies([{ name: 'tl_dash', value: state.token, domain: '127.0.0.1', path: '/', httpOnly: true, sameSite: 'Strict' }]);
    await fctx.addInitScript(() => { window.__TUNLION_FOCUS_ASK__ = 25; });
    const f = await fctx.newPage();
    f.on('pageerror', (e) => errs.push(String(e)));
    state.data.requests = [
      ...[20, 21, 22, 23, 24].map((id) => ({ id, peer: `box-${id}`, capability: 'transfer', ago: '1m ago' })),
      { id: 25, peer: 'web-vps', capability: 'shell', ago: 'now', wants: 'never' },
      { id: 26, peer: 'nas', capability: 'mount', ago: 'now', wants: '2h' },
      { id: 27, peer: 'odd-box', capability: 'shell', ago: 'now', wants: '31535999s' },
      { id: 28, peer: 'long-box', capability: 'shell', ago: 'now', wants: '60d' },
      // Rows as this CLI writes them (#881): `accept` from its one rule,
      // null when the owner must pick.
      { id: 29, peer: 'cli-long', capability: 'mount', ago: 'now', wants: '45d', accept: null },
      { id: 30, peer: 'cli-asked', capability: 'mount', ago: 'now', wants: '3d', accept: '3d' },
    ];
    await f.goto(`${base}/tray.html`);
    const focused = f.locator('[data-testid=tray-ask][data-focused=true]');
    await focused.waitFor({ timeout: 15000 });
    if ((await f.locator('[data-focused=true]').count()) !== 1) fail('more than one ask is focused');
    if (!/web-vps asks for/.test(await focused.innerText())) fail(`the wrong ask is focused: ${await focused.innerText()}`);
    const box = await focused.boundingBox();
    if (!box || box.y < 0 || box.y + box.height > 640) fail(`the focused ask is not scrolled into view: ${JSON.stringify(box)}`);
    const sel = focused.getByTestId('tray-length');
    if ((await sel.inputValue()) !== '1h') fail(`an ask for no end does not start at 1 hour: ${await sel.inputValue()}`);
    const opts = await sel.locator('option').allInnerTexts();
    if (JSON.stringify(opts) !== JSON.stringify(['1 hour', 'Today', '7 days', '30 days'])) fail(`length options ${JSON.stringify(opts)}`);
    if (/no end|never/i.test(await focused.innerText())) fail('the popover offers no end');
    const order = await focused.locator('button').allInnerTexts();
    if (order.indexOf('Decline') < 0 || order.indexOf('Decline') > order.indexOf('Accept')) fail(`Decline is not before Accept: ${order}`);
    const nas = f.getByTestId('tray-ask').filter({ hasText: 'nas asks' });
    if ((await nas.getByTestId('tray-length').inputValue()) !== '2h') fail('an asked window is not the default');
    if ((await nas.getByTestId('tray-length').locator('option').first().innerText()) !== '2 hours') fail('the asked window is not offered first');
    if (!(await f.getByText('Accept allows the length picked. No end is set in Details.').count())) fail('the footer does not say what Accept grants');
    // An odd or over-30-day asked window is not offered: the select starts
    // at 1 hour, and that is what Accept sends.
    const asked3 = f.getByTestId('tray-ask').filter({ hasText: 'cli-asked asks' });
    if ((await asked3.getByTestId('tray-length').inputValue()) !== '3d') fail("the row's accept is not the default");
    for (const peer of ['odd-box', 'long-box', 'cli-long']) {
      const row = f.getByTestId('tray-ask').filter({ hasText: `${peer} asks` });
      const v = await row.getByTestId('tray-length').inputValue();
      const shown = await row.getByTestId('tray-length').evaluate((e) => e.options[e.selectedIndex].text);
      const all = await row.getByTestId('tray-length').locator('option').allInnerTexts();
      if (v !== '1h' || shown !== '1 hour' || all.length !== 4) fail(`${peer}: select ${v} / ${shown} / ${JSON.stringify(all)}`);
    }
    if (mode === 'dark') {
      const odd = f.getByTestId('tray-ask').filter({ hasText: 'odd-box asks' });
      const n0 = state.acts.length;
      await odd.getByTestId('tray-accept').click();
      await f.getByTestId('tray-status').waitFor();
      const ap = state.acts.slice(n0).find((a) => a.verb === 'approve');
      if (!ap || ap.id !== 27 || ap.for !== '1h') fail(`an odd asked window sent ${JSON.stringify(ap)}`);
    }
    if (await f.getByText(/for 1 day/).count()) fail('the old "1 day" copy is still there');
    await shot(`focus-${mode}-${width}`, f); await clean(`focused ask (${mode}, ${width} px)`, f);
    const before = state.acts.length;
    if (mode === 'light') {
      await sel.selectOption('today');
      await focused.getByTestId('tray-accept').click();
      await f.getByTestId('tray-status').waitFor();
      const ap = state.acts.slice(before).find((a) => a.verb === 'approve');
      const mins = ap && /^\d+m$/.test(ap.for) ? parseInt(ap.for, 10) : NaN;
      if (!ap || ap.id !== 25 || ap.cap !== 'shell' || !(mins >= 1 && mins <= 1440)) fail(`Today sent ${JSON.stringify(ap)}`);
      if (!(await f.getByTestId('tray-status').getByText(/web-vps can use .* until midnight/).count())) fail('Today did not say until midnight');
    } else {
      await sel.selectOption('30d');
      await focused.getByTestId('tray-accept').click();
      await f.getByTestId('tray-status').getByText(/web-vps can use/).waitFor({ timeout: 5000 });
      const ap = state.acts.slice(before).find((a) => a.verb === 'approve');
      if (!ap || ap.id !== 25 || ap.for !== '30d') fail(`30 days sent ${JSON.stringify(ap)}`);
      await f.getByTestId('tray-status').getByText(/for 30 days/).waitFor({ timeout: 5000 }).catch(() => fail('30 days did not say so'));
    }
    await shot(`focus-${mode}-${width}-accepted`, f);
    await fctx.close();
  }
  state.data.requests = seed().requests;
  ok('a clicked notification focuses its ask; lengths 1 hour, today, 7 days, 30 days; never no end');

  // 9b. dark
  const dctx = await browser.newContext({ viewport: VIEW, colorScheme: 'dark' });
  await dctx.addCookies([{ name: 'tl_dash', value: state.token, domain: '127.0.0.1', path: '/', httpOnly: true, sameSite: 'Strict' }]);
  const d = await dctx.newPage();
  d.on('pageerror', (e) => errs.push(String(e)));
  state.data.requests = [{ id: 12, peer: 'jane-phone', capability: 'shell', ago: 'now' }];
  await d.goto(`${base}/tray.html`);
  await d.getByTestId('tray-main').waitFor({ timeout: 15000 });
  if ((await d.getByTestId('tray').getAttribute('data-theme')) !== 'dark') fail('the dark system theme is not followed');
  await shot('main-dark', d); await clean('main (dark)', d);
  await d.getByTestId('go-code').click();
  await shot('code-pick-dark', d);
  await dctx.close();
  ok('dark theme follows the system');

  // 10. motion
  const anim = async (pg) => pg.evaluate(() => [...document.querySelectorAll('.tl-pulse, .tl-knock')].map((e) => ({ both: e.classList.contains('tl-pulse') && e.classList.contains('tl-knock'), name: getComputedStyle(e).animationName })));
  const a1 = await anim(p);
  await p.reload(); await p.getByTestId('tray-main').waitFor();
  const moving = await anim(p);
  if (!moving.length || moving.some((x) => x.name === 'none')) fail(`the knock does not play by default: ${JSON.stringify(moving)}`);
  if ([...a1, ...moving].some((x) => x.both)) fail('an element carries both pulse and knock');
  const rctx = await browser.newContext({ viewport: VIEW, colorScheme: 'light', reducedMotion: 'reduce' });
  await rctx.addCookies([{ name: 'tl_dash', value: state.token, domain: '127.0.0.1', path: '/', httpOnly: true, sameSite: 'Strict' }]);
  const r = await rctx.newPage();
  await r.goto(`${base}/tray.html`);
  await r.getByTestId('tray-main').waitFor({ timeout: 15000 });
  const still = await anim(r);
  if (!still.length || still.some((x) => x.name !== 'none')) fail(`motion plays under reduced motion: ${JSON.stringify(still)}`);
  await shot('main-reduced-motion', r);
  await rctx.close();
  ok(`the knock plays (${moving.map((x) => x.name).join(',')}) and stops under reduced motion`);

  // 8. stopped
  state.data.daemon = { running: false, answering: false };
  await p.reload();
  await p.getByTestId('tray-stopped').waitFor({ timeout: 10000 });
  if (!(await p.getByText(/tunlion isn't running/).count())) fail('stopped state text missing');
  if (!(await p.getByText('tunlion up --detach').count())) fail('the stopped state does not give the start command');
  await shot('stopped'); await clean('stopped');
  ok('a stopped daemon shows the stopped state with the start command');
  state.data = seed();

  // 11. injected transport: no HTTP API calls at all
  const ictx = await browser.newContext({ viewport: VIEW, colorScheme: 'light' });
  await ictx.addInitScript((data) => {
    window.__seen = [];
    window.__TUNLION_TRANSPORT__ = async (method, p, body) => {
      window.__seen.push(method + ' ' + p);
      if (p === '/api/state') return { ok: true, status: 200, json: data };
      if (p === '/api/code') return { ok: true, status: 200, json: { ok: true, active: false } };
      return { ok: true, status: 200, json: { ok: true } };
    };
  }, { ...seed(), me: { name: 'shell-box', owner: false, identity: true } });
  const ip = await ictx.newPage();
  ip.on('pageerror', (e) => errs.push(String(e)));
  const before = state.api;
  await ip.goto(`${base}/tray.html`);
  await ip.getByTestId('tray-main').waitFor({ timeout: 15000 });
  if (!(await ip.getByText('on shell-box').count())) fail('the injected transport\'s state is not shown');
  if (state.api !== before) fail(`the page made ${state.api - before} HTTP API calls with a transport injected`);
  const seen = await ip.evaluate(() => window.__seen);
  if (!seen.includes('GET /api/state')) fail(`the transport was not asked for state: ${seen}`);
  await ictx.close();
  ok('an injected transport replaces fetch: no HTTP API calls');

  if (errs.length) fail('page errors: ' + errs.join(' | '));
  await browser.close();
  srv.close();
  console.log('[tray-ui] PASS');
})().catch((e) => fail(e.stack || String(e)));
