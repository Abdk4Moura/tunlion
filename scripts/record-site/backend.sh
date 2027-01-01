#!/usr/bin/env bash
# backend.sh start|stop|url SHA DIR [--public]
#
# An isolated signaling backend for the recordings, on build-1: the repo's own
# backend from SHA's source on a free 127.0.0.1 port. With --public it is also
# published through a throwaway Cloudflare quick tunnel (no account, a random
# trycloudflare.com name that dies with the process), so devices on other
# networks (dovm, GitHub runners) can use it. Nothing else of build-1 is
# published. `url` prints the URL devices use; `stop` ends both.
set -euo pipefail
CMD=$1 SHA=$2 DIR=$3 PUB=${4:-}
: "${RS_WORK:=/work/builder/agents/site-record}"
: "${TUNLION_TEST_VENV:=/work/builder/agents/b1-worker/venv/bin/python}"
SRC=$RS_WORK/cache/$SHA/src
mkdir -p "$DIR"

stop() {
  for f in "$DIR/tunnel.pid" "$DIR/backend.pid"; do
    [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
    rm -f "$f"
  done
}

case "$CMD" in
  stop) stop; exit 0;;
  url) cat "$DIR/url"; exit 0;;
  start) ;;
  *) echo "usage: backend.sh start|stop|url SHA DIR [--public]"; exit 2;;
esac

stop
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
WORK=$DIR
export WORK
# shellcheck source=/dev/null
source "$SRC/cli/tests/lib/backend.sh"
# A copy of the backend, pinned to loopback (app.py binds 0.0.0.0); only the
# quick tunnel, when asked for, publishes it.
rm -rf "$DIR/backend-src"; cp -a "$SRC/backend" "$DIR/backend-src"; rm -rf "$DIR/backend-src/__pycache__"
sed -i 's/host="0.0.0.0"/host="127.0.0.1"/' "$DIR/backend-src/app.py"
grep -q 'host="127.0.0.1"' "$DIR/backend-src/app.py" || { echo "could not pin the backend to 127.0.0.1"; exit 1; }
backend_start "$DIR/backend-src" "$TUNLION_TEST_VENV" "$DIR/backend.log" PORT="$PORT" FIL_ASYNC_MODE=eventlet \
  FIL_SELF_MONKEYPATCH=1 FIL_CLAIM_LIMIT=1000000 FIL_PING_TIMEOUT=120 FIL_PING_INTERVAL=25
echo "$BACKEND_PID" > "$DIR/backend.pid"
for _ in $(seq 60); do curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1 && break; sleep 0.5; done
curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null || { echo "backend did not start"; tail "$DIR/backend.log"; exit 1; }
URL=http://127.0.0.1:$PORT

if [ "$PUB" = "--public" ]; then
  nohup "$RS_WORK/bin/cloudflared" tunnel --no-autoupdate --url "http://127.0.0.1:$PORT" \
    > "$DIR/tunnel.log" 2>&1 < /dev/null &
  echo $! > "$DIR/tunnel.pid"
  URL=""
  for _ in $(seq 90); do
    URL=$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' "$DIR/tunnel.log" | head -1 || true)
    [ -n "$URL" ] && break
    sleep 1
  done
  [ -n "$URL" ] || { echo "the quick tunnel gave no URL"; tail "$DIR/tunnel.log"; stop; exit 1; }
  # The name needs a moment to resolve everywhere.
  for _ in $(seq 60); do curl -fsS "$URL/api/health" >/dev/null 2>&1 && break; sleep 2; done
  curl -fsS "$URL/api/health" >/dev/null || { echo "the tunnel does not reach the backend"; stop; exit 1; }
fi
echo "$URL" > "$DIR/url"
echo "$URL"
