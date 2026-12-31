// Screens of the browser app: the real Tunlion component with fixture states
// (frontend/tests/browser-ui-harness.jsx), in Chromium.
//
//   node capture.cjs OUT_DIR        writes PNGs and captures.json (with the declared list)
const fs = require('fs');
const os = require('os');
const path = require('path');

const FRONT = path.resolve(__dirname, '..', '..', '..', '..', 'frontend');
const { chromium } = require(require.resolve('playwright', { paths: [FRONT] }));
const { buildHarness, serveHarness } = require(path.join(FRONT, 'tests', 'lib', 'ui-harness.cjs'));

const click = (selector) => async (page) => { await page.locator(selector).first().click(); };
const devices = async (page) => { await page.locator('nav button', { hasText: 'Devices' }).first().click(); };
// This list is the browser client's declared screens: [name, fixture, steps].
const SCREENS = [
  ['home', '', []],
  ['home-nobody', 'empty', []],
  ['home-offline', 'offline', []],
  ['home-asks', 'asks', []],
  ['home-transfers', 'transfers', []],
  ['home-superseded', 'superseded', []],
  ['access-review', 'access-review', []],
  ['access-active', 'access-active', []],
  ['access-ended', 'access-ended', []],
  ['devices', '', [devices]],
  ['devices-empty', 'empty', [devices]],
  ['launcher', '', [async (page) => { await page.keyboard.press('Control+k'); }]],
  ['device-sheet', '', [click('[data-testid="peer-tile"]')]],
];
const VIEWS = { desktop: { width: 1280, height: 800, phone: false }, phone: { width: 390, height: 844, phone: true } };

(async () => {
  const out = path.resolve(process.argv[2]);
  fs.mkdirSync(out, { recursive: true });
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'review-web-'));
  const server = await serveHarness(buildHarness(path.join(work, 'bundle.js')), 0);
  const base = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch();
  const captures = [];
  const declared = [];
  for (const [view, size] of Object.entries(VIEWS)) {
    for (const [name, fixture, steps] of SCREENS) {
      const id = `web/${view}/${name}`;
      declared.push(id);
      for (const theme of ['light', 'dark']) {
        const context = await browser.newContext({ viewport: { width: size.width, height: size.height }, reducedMotion: 'reduce', timezoneId: 'UTC', locale: 'en-US' });
        try {
          const page = await context.newPage();
          await page.clock.setFixedTime(new Date('2026-10-05T12:00:00Z'));
          await page.goto(`${base}/?theme=${theme}&fixture=${fixture}${size.phone ? '&phone=1' : ''}`, { waitUntil: 'networkidle' });
          for (const step of steps) await step(page);
          await page.evaluate(() => document.fonts.ready);
          const anchors = await page.evaluate(() => [...document.querySelectorAll('button, [data-testid], h1, h2, b')].map((el) => {
            const r = el.getBoundingClientRect();
            const label = el.dataset.testid || (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 60);
            return { key: `${el.tagName.toLowerCase()}:${label}`, box: [r.x, r.y, r.width, r.height].map(Math.round) };
          }).filter((a) => a.box[2] > 0 && a.box[3] > 0));
          const file = path.join(out, `${view}-${name}-${theme}.png`);
          await page.screenshot({ path: file, animations: 'disabled', caret: 'hide' });
          captures.push({ id, theme, state: fixture || 'default', file, size: [size.width, size.height], anchors });
        } catch (e) {
          console.error(`${id} ${theme}: ${e.message.split('\n')[0]}`); // left uncaptured: shows as missing
        } finally {
          await context.close();
        }
      }
    }
  }
  await browser.close();
  server.close();
  fs.rmSync(work, { recursive: true, force: true });
  fs.writeFileSync(path.join(out, 'captures.json'), JSON.stringify({ declared, captures }));
  console.log(`${captures.length} captures, ${declared.length} screens declared`);
})().catch((e) => { console.error(e); process.exit(1); });
