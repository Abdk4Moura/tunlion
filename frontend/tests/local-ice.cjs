// A local STUN + TURN server for browser gates that open real WebRTC links.
//
// Why (#895): WebKit hands out its host ICE candidates as mDNS names
// (<uuid>.local), and WebKitGTK on a Linux runner never resolves them, so two
// WebKit pages on one machine are left with server-reflexive candidates only.
// With the backend's default ICE list (Google STUN) that srflx address is the
// runner's PUBLIC address, and the pair works only if the runner's NAT
// hairpins. Some CI runners' NATs do not: on those the WebKit data channel
// never opened, in every run (16-runner A/B: 3 runners failed 3/3, all others
// 0/3; with this server 0/48 everywhere).
//
// Production hands out STUN plus TURN (backend/config.py). This gives the
// fixture the same shape, on the runner's own address: STUN answers with the
// host address, so the srflx pair is a direct path on the machine (that is the
// pair the A/B selected every time, never the relay), and TURN is the same
// fallback production has. It is pinned and local, so the gate no longer
// depends on an internet STUN server or on how a runner's NAT behaves.
//
// It never degrades silently: if neither docker nor a `turnserver` binary can
// start it, startLocalIce() throws and the gate must refuse rather than run on
// the internet default.

const { spawn, spawnSync } = require('child_process');
const crypto = require('crypto');
const dgram = require('dgram');
const os = require('os');

const IMAGE = 'coturn/coturn:4.6.2';
const PORT = 3478;

function hostAddress() {
  for (const addrs of Object.values(os.networkInterfaces())) {
    for (const a of addrs || []) {
      if (a.family === 'IPv4' && !a.internal) return a.address;
    }
  }
  return null;
}

// One real STUN Binding request; resolves true on a Binding success response.
function stunAnswers(ip, timeoutMs) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const txid = crypto.randomBytes(12);
    const req = Buffer.alloc(20);
    req.writeUInt16BE(0x0001, 0);
    req.writeUInt16BE(0, 2);
    req.writeUInt32BE(0x2112a442, 4);
    txid.copy(req, 8);
    const done = (v) => { clearTimeout(t); try { sock.close(); } catch {} resolve(v); };
    const t = setTimeout(() => done(false), timeoutMs);
    sock.on('message', (m) => {
      if (m.length >= 20 && m.readUInt16BE(0) === 0x0101 && m.subarray(8, 20).equals(txid)) done(true);
    });
    sock.on('error', () => done(false));
    sock.send(req, PORT, ip);
  });
}

function coturnArgs(ip, user, pass) {
  return ['-n', `--listening-ip=${ip}`, `--relay-ip=${ip}`, `--listening-port=${PORT}`,
    '--min-port=49200', '--max-port=49300', '--realm=tunlion.test', '--lt-cred-mech',
    '--no-tls', '--no-dtls', '--allow-loopback-peers', `--user=${user}:${pass}`, '--cli-password=x'];
}

async function startLocalIce(tag = 'gate') {
  const ip = hostAddress();
  if (!ip) throw new Error('local ICE: no non-loopback IPv4 address to serve STUN/TURN on');
  const user = 'tl';
  const pass = crypto.randomBytes(12).toString('hex');
  let stop = () => {};
  let how = null;
  const name = `tl-ice-${tag}-${process.pid}`;
  const dockerUp = spawnSync('docker', ['run', '-d', '--rm', '--name', name, '--network', 'host', IMAGE,
    ...coturnArgs(ip, user, pass)], { encoding: 'utf8', timeout: 180000 });
  if (dockerUp.status === 0) {
    how = `docker ${IMAGE}`;
    stop = () => { spawnSync('docker', ['rm', '-f', name], { stdio: 'ignore', timeout: 30000 }); };
  } else {
    const bin = spawnSync('sh', ['-c', 'command -v turnserver'], { encoding: 'utf8' }).stdout.trim();
    if (!bin) {
      throw new Error(`local ICE: cannot start coturn (docker: ${(dockerUp.stderr || dockerUp.error || '').toString().trim().slice(0, 200) || 'unavailable'}; no turnserver binary). `
        + 'Install docker or coturn; this gate does not fall back to an internet STUN server.');
    }
    const child = spawn(bin, coturnArgs(ip, user, pass), { stdio: 'ignore' });
    how = bin;
    stop = () => { try { child.kill('SIGKILL'); } catch {} };
  }
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    if (await stunAnswers(ip, 1000)) {
      const iceServers = [
        { urls: `stun:${ip}:${PORT}` },
        { urls: `turn:${ip}:${PORT}?transport=udp`, username: user, credential: pass },
      ];
      return { ip, how, iceServers, stop };
    }
  }
  stop();
  throw new Error(`local ICE: coturn (${how}) never answered a STUN binding request on ${ip}:${PORT} within 30s`);
}

module.exports = { startLocalIce };
