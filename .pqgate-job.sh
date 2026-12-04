set -uo pipefail
J=$PWD
python3 -m venv $J/.venv && $J/.venv/bin/pip install --quiet flask==3.1.0 flask-socketio==5.5.1 flask-cors==5.0.1 eventlet==0.39.0 redis==8.1.0 && echo venv-ok
cd frontend && npm ci --no-audit --no-fund >/dev/null 2>&1 && echo npm-ok
VITE_TUNLION_API= npm run build >/dev/null 2>&1 && echo build-ok
npx playwright install chromium >/dev/null 2>&1 && echo pw-ok
cd $J
sha256sum /home/runner/pqgate-rig/bin/new /home/runner/pqgate-rig/bin/pre
TUNLION_TEST_VENV=$J/.venv/bin/python TUNLION_BIN=/home/runner/pqgate-rig/bin/new TUNLION_CLASSICAL_BIN=/home/runner/pqgate-rig/bin/pre CK_OUT=$J/ck-out \
  timeout 900 node frontend/tests/channel-kex.spec.cjs
echo "SPEC exit=$?"
tar czf $J/ck-out.tgz -C $J ck-out
echo JOB-DONE
