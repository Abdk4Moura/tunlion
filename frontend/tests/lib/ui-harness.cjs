// Builds browser-ui-harness.jsx (the real Tunlion component with a fixture
// state) and serves it. Used by browser-ui.spec.cjs and the review captures.
const { spawnSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const path = require('path');

const TESTS = path.resolve(__dirname, '..');
const FRONT = path.resolve(TESTS, '..');

function buildHarness(out) {
  const r = spawnSync(path.join(FRONT, 'node_modules', '.bin', 'esbuild'),
    [path.join(TESTS, 'browser-ui-harness.jsx'), '--bundle', '--format=iife',
      `--outfile=${out}`, '--loader:.js=jsx', '--jsx=automatic', '--define:process.env.NODE_ENV="production"',
      '--loader:.wasm=file', '--loader:.css=text',
      '--define:import.meta.env={"VITE_TUNLION_API":""}'],
    { cwd: FRONT, encoding: 'utf8' });
  if (r.status !== 0) throw new Error('esbuild harness bundle failed: ' + (r.stderr || r.stdout));
  return out;
}

function serveHarness(bundlePath, port) {
  const bundle = fs.readFileSync(bundlePath);
  const html = '<!doctype html><html><head><meta charset=utf-8><meta name="viewport" content="width=device-width, initial-scale=1"></head><body><div id="root"></div><script src="/bundle.js"></script></body></html>';
  const server = http.createServer((req, res) => {
    if (req.url.startsWith('/bundle.js')) { res.setHeader('content-type', 'text/javascript'); res.end(bundle); }
    else if (req.url.endsWith('.wasm')) { res.statusCode = 404; res.end(); }
    else { res.setHeader('content-type', 'text/html'); res.end(html); }
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

module.exports = { buildHarness, serveHarness };
