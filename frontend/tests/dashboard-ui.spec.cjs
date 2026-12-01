// Dashboard UI gate: the BUILT dashboard bundle (cli/dashboard-dist, the exact
// bytes `tunlion dashboard` serves) in a real Chromium, against a stand-in API
// that keeps the daemon's rules (one-time secret traded for a session cookie).
// It FAILS when:
//   1. the secret in the #fragment does not sign in, or is left in the address
//      bar, or works a second time;
//   2. an ask's Accept does not send approve with the request's id, capability
//      and the window asked for (1h when none), or grants an asked "no end"
//      without a second, explicit click, or defaults one to anything but 1h;
//  14. the Asks view does not show the length (1 hour, Today, 7 days, 30
//      days, the asked one, No end) and the real end time before Accept, or
//      hides that an earlier end clamps it, or scrolls sideways in light,
//      dark, wide or narrow;
//   3. Allow shell takes effect on the first click (it must confirm), or a
//      narrowing (Remove) does not say it applied;
//   4. Cut off on an online device does not confirm first;
//   5. Exposure does not list a high-risk item first;
//   6. a made invitation stays readable after "Copy and hide";
//   7. a nav control cannot be reached with Tab or shows no focus ring;
//   8. on a phone, the bottom nav targets are under 44 px;
//   9. any screen shows an em dash;
//  11. the device ladder does not mark the current rung, offers an illegal
//      move, skips the confirm for a cut off, or omits the undo;
//  13. the device list does not tell the truth about who is reachable: a
//      device not reachable now is not called "offline" with its last-seen
//      time, online ones do not sort first in their group, a capability held
//      twice is named twice, or the Overview counts temporary boxes (CI
//      leases) as your devices online;
//  12. an open invitation is not listed with its uses left, or Withdraw
//      takes effect without a confirm, or sends anything but its id;
//  10. a paired-but-uncertified device is not named "paired, not yet one of
//      your devices" with the CLI's one-line fix, or a PAIRED row on a device
//      with no identity is flagged as if it needed review.
//
//   node frontend/tests/dashboard-ui.spec.cjs        (from the repo root)

const http = require('http');
const fs = require('fs');
const path = require('path');
const { chromium } = require(require.resolve('playwright', { paths: [path.join(__dirname, '..')] }));

const ROOT = path.resolve(__dirname, '..', '..');
const DIST = path.join(ROOT, 'cli', 'dashboard-dist');
const SHOT_DIR = path.join(__dirname, '.relay-shots');
const SECRET = 'ab'.repeat(32);
const NOW = 1792000000;

// The page's own time format (model.js utc).
function utc(secs) {
  const d = new Date(secs * 1000);
  const p = (n) => String(n).padStart(2, '0');
  const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${DAYS[d.getUTCDay()]} ${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`;
}
function fail(msg) { console.error('[dashboard-ui] FAIL:', msg); process.exit(1); }
function ok(msg) { console.log('[dashboard-ui] ok:', msg); }

function seed() {
  return {
    ok: true, now: NOW,
    me: { name: 'laptop', owner: true, identity: true },
    daemon: { running: true, answering: true },
    devices: [
      { name: 'web-vps', state: 'active', online: true, status: 'online', lastSeen: NOW - 5, caps: ['shell', 'transfer'] },
      { name: 'jane-phone', state: 'active', online: false, status: 'offline', lastSeen: NOW - 3600, caps: ['transfer'] },
      { name: 'old-phone', state: 'revoked', online: false, status: 'offline', lastSeen: NOW - 40 * 86400, caps: [] },
      { name: 'pop-os', state: 'active', online: true, status: 'online', lastSeen: NOW - 5, caps: ['transfer'] },
      { name: 'nas', state: 'active', online: false, status: 'offline', lastSeen: NOW - 7200, caps: ['transfer'] },
      { name: 'sib', tier: 'MESH', state: 'active', online: null, status: null, lastSeen: 0, caps: [] },
      { name: 'ci-1', state: 'active', ephemeral: true, online: true, status: 'online', lastSeen: NOW - 5, caps: ['transfer'], accessUntil: NOW + 3600 },
    ],
    perms: [
      { name: 'web-vps', tier: 'FLEET', caveats: [], caps: [
        { action: 'shell', resource: 'self', source: 'grant', valid_until: null, effective: true },
        { action: 'shell', resource: 'self', source: 'pairing', valid_until: null, effective: true },
        { action: 'transfer', resource: 'self', source: 'fleet default', valid_until: null, effective: true }] },
      { name: 'nas', tier: 'FLEET', caveats: [], caps: [
        { action: 'transfer', resource: 'self', source: 'fleet default', valid_until: null, effective: true }] },
      { name: 'ci-1', tier: 'EPHEMERAL', caveats: [], caps: [
        { action: 'transfer', resource: 'self', source: 'enrolment ceiling', valid_until: NOW + 3600, effective: true }] },
      { name: 'jane-phone', tier: 'EXTERNAL', caveats: [], caps: [
        { action: 'transfer', resource: 'self', source: 'enrolment ceiling', valid_until: NOW + 2 * 86400, effective: true }] },
      { name: 'old-phone', tier: 'EXTERNAL', caveats: [], caps: [] },
      { name: 'pop-os', tier: 'NEEDS REVIEW', caveats: ['uncertified: pairing permissions only, not yet one of your devices. If it is yours: `tunlion add pop-os` on your owner device, then `tunlion join <code>` on pop-os'], caps: [
        { action: 'transfer', resource: 'self', source: 'pairing', valid_until: null, effective: null }] },
    ],
    ladder: [
      { name: 'web-vps', kind: 'mine', rung: 'shell', label: 'your device + shell',
        rungs: [
          { rung: 'cut', label: 'cut off', meaning: 'refused on every connection' },
          { rung: 'paired', label: 'paired', meaning: 'you can send each other files; not one of your devices' },
          { rung: 'device', label: 'your device', meaning: 'certified with your owner key: files and your shared folder' },
          { rung: 'shell', label: 'your device + shell', meaning: 'can open a shell here: it can act as you' }],
        moves: [
          { to: 'device', label: 'your device', meaning: 'certified with your owner key: files and your shared folder', dir: 'demote', confirm: false, says: ['web-vps can no longer open a shell here'], needs_terminal: false, undo: 'tunlion promote web-vps' },
          { to: 'cut', label: 'cut off', meaning: 'refused on every connection', dir: 'demote', confirm: true, says: ['web-vps is refused on every connection; its open sessions end'], needs_terminal: false, undo: 'tunlion promote web-vps --to shell' }] },
      { name: 'pop-os', kind: 'mine', rung: 'paired', label: 'paired',
        rungs: [
          { rung: 'cut', label: 'cut off', meaning: 'refused on every connection' },
          { rung: 'paired', label: 'paired', meaning: 'you can send each other files; not one of your devices' },
          { rung: 'device', label: 'your device', meaning: 'certified with your owner key: files and your shared folder' },
          { rung: 'shell', label: 'your device + shell', meaning: 'can open a shell here: it can act as you' }],
        moves: [
          { to: 'device', label: 'your device', meaning: '', dir: 'promote', confirm: false, says: [], needs_terminal: true, undo: 'tunlion demote pop-os' },
          { to: 'cut', label: 'cut off', meaning: 'refused on every connection', dir: 'demote', confirm: true, says: ['pop-os is refused on every connection; its open sessions end'], needs_terminal: false, undo: 'tunlion promote pop-os --to paired' }] },
    ],
    invitations: [
      { id: '0123456789ab', name: 'ci', kind: 'device', allow: ['transfer'], uses: 1, maxUses: 20, usesLeft: 19, expires: NOW + 30 * 86400, created: NOW - 3600 },
      { id: 'abcdef012345', name: 'alice', kind: 'person', allow: ['transfer'], uses: 0, maxUses: 'forever', usesLeft: null, expires: NOW + 86400, created: NOW - 60 },
    ],
    // `accept` as the CLI fills it (api_types::accept_window): what was
    // asked, else 1h; an ask for no end gets 1h too.
    requests: [
      { id: 7, peer: 'jane-phone', capability: 'shell', ago: '3m ago', accept: '1h' },
      { id: 8, peer: 'mac', capability: 'shell', ago: '1m ago', wants: 'never', accept: '1h' },
      { id: 9, peer: 'nas', capability: 'mount', ago: '2m ago', wants: '3d', accept: '3d' },
      // ci-1's access here ends in an hour (accessUntil): a 7 day Accept is
      // clamped to it, and the page says so.
      { id: 10, peer: 'ci-1', capability: 'mount', ago: '1m ago', wants: '7d', accept: '7d' },
      // Longer than 30 days: the CLI leaves the length to the owner (null);
      // the asked 45 days is on offer, never the default.
      { id: 11, peer: 'pop-os', capability: 'mount', ago: '1m ago', wants: '45d', accept: null },
    ],
    history: ['2026-10-14 07:13:37 web-vps opened a shell', '2026-10-14 08:15:02 received notes.txt from jane-phone'],
  };
}

function startServer() {
  const state = { used: false, token: 'tok' + Math.random().toString(36).slice(2), data: seed(), acts: [] };
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
  const srv = http.createServer((req, res) => {
    const send = (code, body, extra = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...extra }); res.end(JSON.stringify(body)); };
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const url = req.url.split('?')[0];
      if (req.method === 'GET' && !url.startsWith('/api/')) {
        const f = url === '/' ? 'dashboard.html' : url.slice(1);
        const p = path.join(DIST, path.basename(f));
        if (!fs.existsSync(p)) { res.writeHead(404); return res.end(); }
        res.writeHead(200, { 'Content-Type': types[path.extname(p)] || 'application/octet-stream' });
        return res.end(fs.readFileSync(p));
      }
      if (url === '/api/session') {
        const s = (JSON.parse(body || '{}').secret) || '';
        if (state.used || s !== SECRET) return send(401, { ok: false, error: 'This link was already used. Run tunlion dashboard again for a new one.' });
        state.used = true;
        return send(200, { ok: true }, { 'Set-Cookie': `tl_dash=${state.token}; HttpOnly; SameSite=Strict; Path=/` });
      }
      const cookie = (req.headers.cookie || '').includes(`tl_dash=${state.token}`);
      if (!cookie) return send(401, { ok: false, error: 'Not signed in.' });
      if (url === '/api/state') return send(200, state.data);
      if (url === '/api/act') { const a = JSON.parse(body); state.acts.push(a); return send(200, { ok: true, exit: 0, message: '' }); }
      if (url === '/api/invite') { state.acts.push({ verb: 'invite', ...JSON.parse(body) }); return send(200, { ok: true, invitation: 'TUNLION-INVITATION-v1:SECRETMATERIALXYZ' }); }
      send(404, { ok: false });
    });
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({ srv, state, port: srv.address().port })));
}

(async () => {
  for (const f of ['dashboard.html', 'dashboard.js', 'dashboard.css']) if (!fs.existsSync(path.join(DIST, f))) fail(`cli/dashboard-dist/${f} missing`);
  fs.mkdirSync(SHOT_DIR, { recursive: true });
  const { srv, state, port } = await startServer();
  const base = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({ headless: true, ...(process.env.TUNLION_CHROMIUM ? { executablePath: process.env.TUNLION_CHROMIUM } : {}) });
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: 'light' });
  const p = await ctx.newPage();
  const errs = [];
  p.on('pageerror', (e) => errs.push(String(e)));
  const shot = (n) => p.screenshot({ path: path.join(SHOT_DIR, `dashboard-${n}.png`), fullPage: false });
  const noEmDash = async (where) => { const t = await p.evaluate(() => document.body.innerText); if (/[—–]/.test(t)) fail(`em or en dash on ${where}`); };

  // 1. sign in, fragment cleared
  await p.goto(`${base}/#k=${SECRET}`);
  await p.getByRole('heading', { name: 'Overview', exact: true }).waitFor({ timeout: 15000 });
  if (p.url().includes('#')) fail(`the secret is still in the address bar: ${p.url()}`);
  ok('signed in with the fragment secret; address bar cleared');
  await shot('overview'); await noEmDash('overview');

  // 13. presence: your devices counted apart from temporary boxes, offline
  // said as offline with when it was last seen, online first, no repeats.
  const statText = (await p.getByTestId('stat-online').innerText()).replace(/\s+/g, ' ');
  if (!/1 of 3 your devices online/.test(statText)) fail(`the Overview online stat says "${statText}", want 1 of 3 your devices online`);
  if (!/1 of 1 temporary online/.test(statText)) fail(`the Overview does not count temporary boxes apart: "${statText}"`);
  await p.getByRole('button', { name: 'Devices and people', exact: true }).click();
  await p.getByRole('heading', { name: 'Devices and people', exact: true }).waitFor();
  const listText = await p.evaluate(() => document.querySelector('main').innerText);
  if (/\bidle\b/i.test(listText)) fail('a device is still called idle');
  if (/shell, shell/.test(listText)) fail('a capability held from two sources is named twice');
  const rowsText = await p.getByTestId('device-row').allInnerTexts();
  const iWeb = rowsText.findIndex((t) => t.includes('web-vps'));
  const iNas = rowsText.findIndex((t) => t.includes('nas'));
  if (!(iWeb >= 0 && iNas > iWeb)) fail(`online web-vps is not listed before offline nas: ${iWeb} ${iNas}`);
  const nasRow = rowsText[iNas];
  if (!/offline/.test(nasRow) || !/last seen 2 h ago/.test(nasRow)) fail(`an offline row does not say offline and when it was last seen: ${nasRow}`);
  if (/last seen/.test(rowsText[iWeb])) fail(`an online row repeats a last-seen time: ${rowsText[iWeb]}`);
  if (!(await p.getByText(/^Temporary · 1$/i).count())) fail('temporary boxes are not a group of their own');
  if (!(await p.getByText(/^My devices · 3$/i).count())) fail('a device known only from the owner roster is not listed under My devices');
  const sibRow = rowsText[rowsText.findIndex((t) => t.includes('sib'))] || '';
  if (/offline|online/.test(sibRow) || !/known from your owner/.test(sibRow)) fail(`a roster-only device claims a liveness or hides why: ${sibRow}`);
  ok('presence: offline with last seen, online first, no repeated capability, temporary boxes apart');
  await p.getByRole('button', { name: 'Overview', exact: true }).click();
  await p.getByRole('heading', { name: 'Overview', exact: true }).waitFor();

  // 2. accept an ask
  await p.getByTestId('ask-accept').first().click();
  await p.waitForTimeout(300);
  const ap = state.acts.find((a) => a.verb === 'approve');
  if (!ap || ap.id !== 7 || ap.cap !== 'shell' || ap.for !== '1h') fail(`approve sent ${JSON.stringify(ap)}`);
  ok('Accept sends approve with id, capability and the default 1h (no window asked)');
  // An ask for no end says so. Its default is 1 hour, like every surface
  // (#881: no end is never the default, also when asked); No end is its own
  // choice, granted only on a second, explicit click. (This used to preselect
  // No end; changed on purpose with the one rule.)
  const never = p.getByTestId('ask').filter({ hasText: 'mac' });
  if (!(await never.getByTestId('ask-window').getByText('with NO END').count())) fail('a no-end ask does not say NO END');
  if ((await never.getByRole('radio', { checked: true }).innerText()) !== '1 hour') fail('a no-end ask does not default to 1 hour');
  await never.getByRole('radio', { name: 'No end' }).click();
  const beforeNever = state.acts.filter((a) => a.verb === 'approve').length;
  await never.getByTestId('ask-accept').click();
  await p.waitForTimeout(200);
  if (state.acts.filter((a) => a.verb === 'approve').length !== beforeNever) fail('a no-end ask was granted on the first click');
  await never.getByTestId('ask-accept').click();
  await p.waitForTimeout(300);
  const ap8 = state.acts.find((a) => a.verb === 'approve' && a.id === 8);
  if (!ap8 || ap8.for !== 'never' || ap8.confirm !== true) fail(`no-end approve sent ${JSON.stringify(ap8)}`);
  ok('a no-end ask shows NO END, defaults to 1 hour, and grants no end only on the second, explicit click');

  // 14. #881: the length is shown and picked before Accept. The picker
  // offers 1 hour, Today, 7 days, 30 days, the asked length when it is not
  // one of those, and No end; the line under it names the real end time,
  // and says so when an earlier end clamps it.
  await p.getByRole('button', { name: /^Asks/ }).first().click();
  await p.getByRole('heading', { name: 'Asks', exact: true }).waitFor();
  const card = (who) => p.getByTestId('ask').filter({ hasText: who });
  const opts = await card('jane-phone').getByRole('radio').allInnerTexts();
  if (opts.join('|') !== '1 hour|Today|7 days|30 days|No end') fail(`the length picker offers ${opts.join('|')}`);
  const janeEnds = await card('jane-phone').getByTestId('ask-ends').innerText();
  if (!janeEnds.includes(`Ends ${utc(NOW + 3600)}`)) fail(`the default 1 hour does not name its end: ${janeEnds}`);
  const nasOpts = await card('nas').getByRole('radio').allInnerTexts();
  if (nasOpts[0] !== '3 days (asked)' || (await card('nas').getByRole('radio', { checked: true }).innerText()) !== '3 days (asked)') fail(`an asked 3 days is not offered first and picked: ${nasOpts.join('|')}`);
  if (!(await card('nas').getByTestId('ask-ends').innerText()).includes(`Ends ${utc(NOW + 3 * 86400)}`)) fail('an asked 3 days does not name its end');
  await card('nas').getByRole('radio', { name: '7 days' }).click();
  if (!(await card('nas').getByTestId('ask-ends').innerText()).includes(`Ends ${utc(NOW + 7 * 86400)}`)) fail('picking 7 days does not move the end shown');
  if ((await card('pop-os').getByRole('radio', { checked: true }).innerText()) !== '1 hour') fail('an ask past 30 days is not left at 1 hour');
  if ((await card('pop-os').getByRole('radio').first().innerText()) !== '45 days (asked)') fail('an ask past 30 days is not offered as an explicit pick');
  const ci = card('ci-1').getByTestId('ask-ends');
  if ((await ci.getAttribute('data-clamped')) !== 'true' || !/when ci-1's access here ends/.test(await ci.innerText()) || !(await ci.innerText()).includes(utc(NOW + 3600))) fail(`a 7 day Accept clamped by an earlier end does not say so: ${await ci.innerText()}`);
  await card('jane-phone').getByRole('radio', { name: 'Today' }).click();
  const n0 = state.acts.length;
  await card('jane-phone').getByTestId('ask-accept').click();
  await p.waitForTimeout(300);
  const today = state.acts.slice(n0).find((a) => a.verb === 'approve');
  if (!today || today.id !== 7 || !/^[1-9]\d*m$/.test(today.for) || parseInt(today.for, 10) > 1440) fail(`Today sent ${JSON.stringify(today)}`);
  await card('nas').getByRole('radio', { name: '3 days (asked)' }).click();
  const n1 = state.acts.length;
  await card('nas').getByTestId('ask-accept').click();
  await p.waitForTimeout(300);
  const ap9 = state.acts.slice(n1).find((a) => a.verb === 'approve');
  if (!ap9 || ap9.id !== 9 || ap9.for !== '3d') fail(`the asked 3 days sent ${JSON.stringify(ap9)}`);
  ok('the Asks view shows the length and its end before Accept, offers the asked length, sends Today as minutes, and says when an earlier end clamps it');
  for (const [mode, w, h] of [['light', 1280, 860], ['dark', 1280, 860], ['light', 390, 844], ['dark', 390, 844]]) {
    const c = await browser.newContext({ viewport: { width: w, height: h }, colorScheme: mode });
    await c.addCookies([{ name: 'tl_dash', value: state.token, domain: '127.0.0.1', path: '/', httpOnly: true, sameSite: 'Strict' }]);
    const q = await c.newPage();
    q.on('pageerror', (e) => errs.push(String(e)));
    await q.goto(`${base}/#asks`);
    await q.getByRole('heading', { name: 'Asks', exact: true }).waitFor({ timeout: 15000 });
    const n = await q.getByTestId('ask-ends').count();
    if (n !== 5) fail(`${mode} ${w}px: ${n} end lines for 5 asks`);
    const wide = await q.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (wide > 1) fail(`${mode} ${w}px: the Asks view scrolls sideways by ${wide}px`);
    for (const t of await q.getByTestId('ask-ends').allInnerTexts()) {
      const box = await q.getByTestId('ask-ends').filter({ hasText: t.slice(0, 20) }).first().boundingBox();
      if (!box || box.x < 0 || box.x + box.width > w + 1) fail(`${mode} ${w}px: an end line is cut off: ${t}`);
    }
    // Every length keeps its whole label (it used to clip "3 days (asked)").
    const clipped = await q.$$eval('[data-testid=ask] [role=radio]', (bs) => bs.filter((b) => b.scrollWidth > b.clientWidth + 1).map((b) => b.innerText));
    if (clipped.length) fail(`${mode} ${w}px: clipped length labels: ${clipped.join('|')}`);
    const t = await q.evaluate(() => document.body.innerText);
    if (/[—–]/.test(t)) fail(`em or en dash on asks ${mode} ${w}px`);
    await q.screenshot({ path: path.join(SHOT_DIR, `dashboard-asks-${mode}-${w}.png`), fullPage: true });
    await c.close();
  }
  ok('the Asks view with lengths and ends renders in light and dark, wide and narrow, with no sideways scroll');
  await p.getByRole('button', { name: 'Overview', exact: true }).click();
  await p.getByRole('heading', { name: 'Overview', exact: true }).waitFor();

  // 3. device page: Allow shell confirms; Remove says applied
  await p.getByRole('button', { name: 'Devices and people', exact: true }).click();
  await p.getByRole('button', { name: /jane-phone/ }).first().click();
  await p.getByRole('heading', { name: 'jane-phone', exact: true }).waitFor();
  const before = state.acts.length;
  await p.getByRole('button', { name: 'Allow shell' }).first().click();
  await p.waitForTimeout(200);
  if (state.acts.length !== before) fail('Allow shell took effect without a confirm');
  if (!(await p.getByText(/A shell lets jane-phone do anything you can/).count())) fail('no shell warning before granting');
  await p.getByRole('button', { name: 'Allow shell' }).last().click();
  await p.waitForTimeout(300);
  const g = state.acts[state.acts.length - 1];
  if (!(g.verb === 'grant' && g.device === 'jane-phone' && g.cap === 'shell')) fail(`grant sent ${JSON.stringify(g)}`);
  if (!(await p.getByText(/Applied on laptop/).count())) fail('a grant did not say it applied on this device');
  ok('Allow shell confirms first, then applies on this device');
  await shot('device'); await noEmDash('device page');

  // 11. the ladder: the current rung is marked, only legal moves are offered,
  // a confirm says what changes and the undo, and Yes sends the ladder verb.
  await p.getByRole('button', { name: 'Devices and people', exact: true }).click();
  await p.getByRole('button', { name: /web-vps/ }).first().click();
  await p.getByTestId('ladder').waitFor();
  if ((await p.getByTestId('rung-shell').getAttribute('data-current')) !== 'yes') fail('the ladder does not mark the current rung');
  if (await p.getByTestId('move-shell').count()) fail('the current rung is offered as a move');
  if (await p.getByTestId('move-paired').count()) fail('an illegal move (your device -> paired) is offered');
  const n11 = state.acts.length;
  await p.getByTestId('move-cut').click();
  await p.getByTestId('ladder-confirm').waitFor();
  if (state.acts.length !== n11) fail('a cut off on the ladder took effect without a confirm');
  if (!(await p.getByTestId('ladder-confirm').getByText('Undo: tunlion promote web-vps --to shell').count())) fail('the ladder confirm does not name the undo');
  await shot('ladder-confirm'); await noEmDash('ladder confirm');
  await p.getByTestId('ladder-yes').click();
  await p.waitForTimeout(300);
  const la = state.acts[state.acts.length - 1];
  if (!(la.verb === 'demote' && la.device === 'web-vps' && la.to === 'cut')) fail(`ladder sent ${JSON.stringify(la)}`);
  await p.getByRole('button', { name: 'Devices and people', exact: true }).click();
  await p.getByRole('button', { name: /pop-os/ }).first().click();
  await p.getByTestId('ladder').waitFor();
  if (!(await p.getByTestId('move-device').getByText(/tunlion promote pop-os/).count())) fail('the your-device move does not send the person to the terminal code step');
  ok('the ladder marks the rung, offers only legal moves, confirms with the undo and sends demote --to cut');

  // 4. cut off an online device confirms
  await p.getByRole('button', { name: 'Devices and people', exact: true }).click();
  await p.getByRole('button', { name: /web-vps/ }).first().click();
  await p.getByRole('heading', { name: 'web-vps', exact: true }).waitFor();
  const n4 = state.acts.length;
  await p.getByTestId('cut').click();
  await p.waitForTimeout(200);
  if (state.acts.length !== n4) fail('Cut off on an online device took effect without a confirm');
  if (!(await p.getByText(/is online now/).count())) fail('Cut off on an online device does not say it is online');
  await p.getByRole('button', { name: 'Cut off and close' }).click();
  await p.waitForTimeout(300);
  if (state.acts[state.acts.length - 1].verb !== 'cut') fail('confirmed cut off was not sent');
  ok('Cut off on an online device confirms first');

  // 5. exposure riskiest first
  await p.locator('nav[aria-label=Dashboard]').getByRole('button', { name: /^Exposure/ }).click();
  await p.getByRole('heading', { name: 'Exposure', exact: true }).waitFor();
  const risks = await p.$$eval('[data-testid=exposure-item]', (xs) => xs.map((x) => x.dataset.risk));
  if (!risks.length || risks[0] !== 'high') fail(`exposure order ${risks}`);
  ok(`exposure lists high first (${risks.join(',')})`);
  // 10. the uncertified pairing, in the CLI's words, with its one-line fix.
  const review = p.locator('[data-testid=exposure-item]', { hasText: 'pop-os is paired, not yet one of your devices' });
  if (!(await review.count())) fail('the uncertified pairing is not named "paired, not yet one of your devices"');
  if (!(await review.getByText(/tunlion add pop-os/).count())) fail('the review item does not carry the one-line fix');
  if ((await p.evaluate(() => document.body.innerText)).includes('trusted without a certified identity')) fail('the old jargon title is still shown');
  ok('an uncertified pairing reads "paired, not yet one of your devices" with the fix');
  await shot('exposure'); await noEmDash('exposure');

  // 10b. on a device with no identity (the CLI reports its pairing as EXTERNAL there), nothing is flagged for review.
  const saved = state.data;
  state.data = JSON.parse(JSON.stringify(saved));
  state.data.me = { name: 'pop-os', owner: false, identity: false };
  state.data.devices = [{ name: 'dovm', state: 'active', online: true, status: 'online', lastSeen: NOW - 5, caps: ['transfer'] }];
  state.data.perms = [{ name: 'dovm', tier: 'EXTERNAL', caveats: [], caps: [{ action: 'transfer', resource: 'self', source: 'pairing', valid_until: null, effective: null }] }];
  state.data.requests = [];
  await p.reload();
  await p.locator('nav[aria-label=Dashboard]').getByRole('button', { name: /^Exposure/ }).click();
  await p.getByRole('heading', { name: 'Exposure', exact: true }).waitFor();
  if ((await p.evaluate(() => document.body.innerText)).includes('not yet one of your devices')) fail('a pairing on a device with no identity was flagged for review');
  ok('a pairing on a device with no identity is not flagged for review');
  await shot('exposure-paired'); await noEmDash('exposure (paired)');
  state.data = saved;
  await p.reload();
  await p.getByRole('heading', { name: 'Overview', exact: true }).waitFor({ timeout: 15000 });

  // 12. open invitations: listed with uses left; Withdraw confirms, then
  // sends the invitation's id and nothing else.
  await p.getByRole('button', { name: 'Codes and invitations', exact: true }).click();
  await p.getByTestId('open-invitations').waitFor();
  const invRows = await p.getByTestId('invitation-row').count();
  if (invRows !== 2) fail(`open invitations listed ${invRows} rows, want 2`);
  if (!(await p.getByTestId('open-invitations').getByText('19 of 20 left').count())) fail('an open invitation does not show its uses left');
  if (!(await p.getByTestId('open-invitations').getByText('any number, not used yet').count())) fail('a reusable invitation does not say it has no count');
  const n12 = state.acts.length;
  await p.getByTestId('withdraw').first().click();
  await p.waitForTimeout(200);
  if (state.acts.length !== n12) fail('Withdraw took effect without a confirm');
  if (!(await p.getByText(/Already joined devices are not affected/).count())) fail('the withdraw confirm does not say joined devices are unaffected');
  await shot('withdraw-confirm'); await noEmDash('withdraw confirm');
  await p.getByTestId('withdraw-yes').click();
  await p.waitForTimeout(300);
  const wd = state.acts[state.acts.length - 1];
  if (!(wd.verb === 'withdraw' && wd.invite === '0123456789ab' && Object.keys(wd).length === 2)) fail(`withdraw sent ${JSON.stringify(wd)}`);
  ok('open invitations list uses left; Withdraw confirms and sends only the id');
  await p.getByRole('button', { name: 'Overview', exact: true }).click();

  // 6. invitation shown once
  await p.getByRole('button', { name: 'Codes and invitations', exact: true }).click();
  await p.getByTestId('make-invite').click();
  await p.getByTestId('secret').waitFor();
  await shot('invitation');
  await p.getByRole('button', { name: 'Copy and hide' }).click();
  await p.waitForTimeout(200);
  if (await p.getByTestId('secret').count()) fail('the invitation is still shown after Copy and hide');
  if ((await p.evaluate(() => document.body.innerText)).includes('SECRETMATERIALXYZ')) fail('the invitation text is still in the page');
  ok('an invitation is shown once and hidden after copying');

  // 7. keyboard reach and focus ring
  await p.getByRole('button', { name: 'Overview', exact: true }).focus();
  await p.keyboard.press('Tab');
  const ring = await p.evaluate(() => { const e = document.activeElement; const s = getComputedStyle(e); return { tag: e.tagName, text: e.innerText, outline: s.outlineStyle, w: s.outlineWidth }; });
  if (ring.tag !== 'BUTTON' || ring.outline === 'none' || ring.w === '0px') fail(`focus after Tab: ${JSON.stringify(ring)}`);
  ok(`Tab moves to "${ring.text.split('\n')[0]}" with a visible ring`);

  // 1b. the secret works once
  const ctx2 = await browser.newContext();
  const p2 = await ctx2.newPage();
  await p2.goto(`${base}/#k=${SECRET}`);
  await p2.getByText('This link did not open the dashboard').waitFor({ timeout: 10000 });
  ok('a second use of the same link is refused');
  await ctx2.close();

  // 8. phone nav targets
  const ph = await browser.newContext({ viewport: { width: 390, height: 844 }, colorScheme: 'dark' });
  const pp = await ph.newPage();
  await pp.addInitScript(() => {});
  await ph.addCookies([{ name: 'tl_dash', value: state.token, domain: '127.0.0.1', path: '/', httpOnly: true, sameSite: 'Strict' }]);
  await pp.goto(`${base}/`);
  await pp.getByRole('heading', { name: 'Overview', exact: true }).waitFor({ timeout: 15000 });
  const heights = await pp.$$eval('nav[aria-label=Dashboard] button', (bs) => bs.map((b) => b.getBoundingClientRect().height));
  if (!heights.length || heights.some((h) => h < 44)) fail(`phone nav heights ${heights}`);
  ok(`phone nav targets ${heights.map(Math.round).join(',')} px`);
  await pp.screenshot({ path: path.join(SHOT_DIR, 'dashboard-phone-dark.png') });
  await ph.close();

  if (errs.length) fail('page errors: ' + errs.join(' | '));
  await browser.close();
  srv.close();
  console.log('[dashboard-ui] PASS');
})().catch((e) => fail(e.stack || String(e)));
