// A TURN relay on loopback for the browser gates that pair two pages on one
// runner (TUNLION_TURN=1), as the relay upgrade gate runs one. Two pages on one
// machine have only host candidates, and WebKit hides those behind mDNS names
// the runner may not resolve, so without a relay whether the link comes up is
// the runner's multicast and not the product. With one, a link that does not
// connect direct escalates to the relay (useTunlion's stuck ladder).
const { spawn } = require('node:child_process');

const PORT = Number(process.env.TUNLION_TURN_PORT || 3490);
const SECRET = 'browser-gates-turn-secret';
let proc = null;

/// Start coturn when TUNLION_TURN=1; `onError` is called if it cannot start.
function startTurn(onError) {
  if (process.env.TUNLION_TURN !== '1') return;
  proc = spawn('turnserver', [
    '-n', '--no-tls', '--no-dtls', '--no-cli', '--listening-ip=127.0.0.1', '--relay-ip=127.0.0.1',
    `--listening-port=${PORT}`, '--min-port=49300', '--max-port=49400', '--realm=tunlion.sim',
    '--lt-cred-mech', '--fingerprint', '--allow-loopback-peers', `--static-auth-secret=${SECRET}`,
  ], { stdio: 'ignore' });
  proc.on('error', (e) => onError(`turnserver did not start: ${e.message} (install coturn, or unset TUNLION_TURN)`));
}

/// The backend environment that points its ICE config at that relay (empty when off).
function turnEnv() {
  if (process.env.TUNLION_TURN !== '1') return {};
  return { FIL_TURN_HOST: `turn:127.0.0.1:${PORT}?transport=udp`, FIL_TURN_SECRET: SECRET, FIL_TURN_TTL: '3600' };
}

function stopTurn() { try { proc && proc.kill('SIGKILL'); } catch {} }

module.exports = { startTurn, turnEnv, stopTurn };
