#!/usr/bin/env bash
# net.sh SHA B1OUT: the cross-network recordings (run on dovm).
#
#   1. build-1 starts an isolated backend from SHA's source and publishes it
#      through a throwaway quick tunnel (backend.sh --public).
#   2. dovm runs the owner's device `vps` of a brand-new throwaway mesh, as
#      the unprivileged user nobody, with its own config dir and HOME under
#      $RS_LOCAL (never the owner's daemon, config or HOME). Its recovery
#      phrase is written to a file only this run reads, and deleted at the end.
#   3. vps makes two single-use join keys that expire in an hour (ci and exit)
#      and grants; the keys become repository secrets for this run only, and
#      record-net.yml starts two fresh runners that join with them.
#   4. vps records its side (reach across networks, the join keys, the ssh
#      timing run), grants ci-runner the exit route on exit-box (with the
#      phrase, as the owner would), waits for the runner's exit recording, and
#      says done (a file sent over tunlion).
#   5. The sealed casts come back, are opened here, rendered on build-1
#      (public IPs rewritten) into B1OUT/publish with manifest-net.json.
#   Cleanup always: secrets deleted, vps down and wiped, backend stopped.
set -euo pipefail
SHA=$1 B1OUT=$2
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${RS_B1:=build-1}" "${RS_WORK:=/work/builder/agents/site-record}" "${RS_REPO:=Abdk4Moura/tunlion}"
: "${RS_REF:=ci/record-site}"
: "${RS_LOCAL:=/var/tmp/site-record}"   # on disk (dovm's /tmp is RAM); outside /root so nobody can use it
L=$RS_LOCAL
V=$L/vps
NOBODY=65534
say() { echo "net: $*" >&2; }
b1() { ssh -o ServerAliveInterval=30 "$RS_B1" "$@" </dev/null; }

cleanup() {
  set +e
  gh secret delete RS_NET_KEY_CI -R "$RS_REPO" >/dev/null 2>&1
  gh secret delete RS_NET_KEY_EXIT -R "$RS_REPO" >/dev/null 2>&1
  gh secret delete RS_NET_KEY_LAPTOP -R "$RS_REPO" >/dev/null 2>&1
  [ -x "$L/tunlion" ] && as_vps "$L/tunlion" down --yes >/dev/null 2>&1
  b1 "bash $RS_WORK/scripts/backend.sh stop $SHA $B1OUT/raw/net/backend" >/dev/null 2>&1
  [ -n "${RB:-}" ] && git -C "$SELF/../.." push -q origin --delete "$RB" 2>/dev/null
  rm -rf "$V" "$L/seal" "$L/dl"
}
trap cleanup EXIT

# ---- the commit's CLI, on dovm's disk
mkdir -p "$L"; chmod 755 "$L"
rsync -a "$RS_B1:$RS_WORK/cache/$SHA/cli/tunlion" "$L/tunlion"
rm -rf "$L/lib"; cp -r "$SELF/lib" "$L/lib"; chmod -R a+rX "$L/lib" "$L/tunlion"

# ---- 1. the backend
b1 "mkdir -p $B1OUT/raw/net"
SERVER=$(b1 "RS_WORK=$RS_WORK bash $RS_WORK/scripts/backend.sh start $SHA $B1OUT/raw/net/backend --public" | tail -1)
case "$SERVER" in https://*) ;; *) say "no public backend: $SERVER"; exit 1;; esac
say "backend $SERVER"

# ---- 2. vps, as nobody
rm -rf "$V"; mkdir -p "$V/home/.ssh" "$V/home/run" "$V/cfg" "$V/drop" "$V/work"
chown -R $NOBODY:$NOBODY "$V"; chmod 700 "$V/home" "$V/home/run" "$V/home/.ssh"
VENV=(HOME=$V/home TUNLION_CONFIG_DIR=$V/cfg TUNLION_SERVER=$SERVER TUNLION_AUTO_PROXY=0
      TUNLION_NONINTERACTIVE=1 NO_COLOR=1 XDG_RUNTIME_DIR=$V/home/run PATH=$L/bin:/usr/local/bin:/usr/bin:/bin)
as_vps() { ( cd "$V/work" && setpriv --reuid=$NOBODY --regid=$NOBODY --clear-groups --inh-caps=-all \
  env -i "${VENV[@]}" "$@" ); }
mkdir -p "$L/bin"; ln -sf "$L/tunlion" "$L/bin/tunlion"
as_vps "$L/tunlion" setup --posture files --primary-device --name vps --phrase-out "$V/home/phrase.txt" --yes \
  > "$L/setup.log" 2>&1 || { say "setup failed"; tail -5 "$L/setup.log"; exit 1; }
as_vps "$L/tunlion" up --detach --dir "$V/drop" >/dev/null
as_vps ssh-keygen -q -t ed25519 -N "" -C vps -f "$V/home/.ssh/id_ed25519"
phrase() { cat "$V/home/phrase.txt"; }
vj() { as_vps "$L/tunlion" "$@" --json 2>/dev/null; }

# ---- 3. keys (ci-runner: group ci, ephemeral; exit-box and laptop: the
#      owner's own devices), grants, secrets, the runners
key() { phrase | as_vps "$L/tunlion" join-key create --group "$1" --expires 1h --uses 1 ${2:-} --phrase-file - --json \
  | python3 -c 'import json,sys; print(json.loads(sys.stdin.read().strip().splitlines()[-1])["token"])'; }
key ci --ephemeral | gh secret set RS_NET_KEY_CI -R "$RS_REPO" >/dev/null
# exit-box is one of the owner's own devices too: a router serves an exit
# route only when the owner's signed grant reaches it, and a temporary
# key-joined device does not get the owner's rules.
own_key() { phrase | as_vps "$L/tunlion" join-key create --own-devices --name "$1" --expires 1h --phrase-file - --json \
  | python3 -c 'import json,sys; print(json.loads(sys.stdin.read().strip().splitlines()[-1])["token"])'; }
own_key exit-box | gh secret set RS_NET_KEY_EXIT -R "$RS_REPO" >/dev/null
# laptop: one of the owner's own devices (a route grant reaches the owner's
# devices; a temporary key-joined runner does not get one).
own_key laptop | gh secret set RS_NET_KEY_LAPTOP -R "$RS_REPO" >/dev/null
vj grant group:ci shell >/dev/null                      # ci-runner may exec here (as nobody)
r=0; vj grant vps shell --on group:ci >/dev/null || r=$?  # vps may ssh into ci-runner: owner proof
[ $r = 0 ] || [ $r = 17 ] || { say "grant vps shell on group:ci failed ($r)"; exit 1; }
[ $r = 17 ] && phrase | as_vps "$L/tunlion" pending confirm --phrase-file - --yes >/dev/null

mkdir -p "$L/seal"; chmod 700 "$L/seal"
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$L/seal/k.pem"
openssl pkey -in "$L/seal/k.pem" -pubout -out "$L/seal/k.pub"
# A dispatch needs the workflow on the default branch; a push to a throwaway
# branch carrying the inputs starts it from any ref.
RB=ci/record-net-run-$(date -u +%Y%m%d%H%M%S)
rm -rf "$L/rb"; git -C "$SELF/../.." worktree add -q -f --detach "$L/rb" "origin/$RS_REF" 2>/dev/null \
  || { git -C "$SELF/../.." fetch -q origin "$RS_REF"; git -C "$SELF/../.." worktree add -q -f --detach "$L/rb" "origin/$RS_REF"; }
python3 - "$L/rb/record-net-inputs.json" "$SHA" "$SERVER" "$(cat "$V/home/.ssh/id_ed25519.pub")" "$(base64 -w0 "$L/seal/k.pub")" <<'PY'
import json, sys
json.dump(dict(zip(["sha", "server", "ssh_pub", "seal"], sys.argv[2:6]), hold="30"), open(sys.argv[1], "w"))
PY
git -C "$L/rb" add record-net-inputs.json
git -C "$L/rb" commit -qm "record-net: inputs for one recording run"
HEAD_SHA=$(git -C "$L/rb" rev-parse HEAD)
git -C "$L/rb" push -q origin "HEAD:refs/heads/$RB"
git -C "$SELF/../.." worktree remove -f "$L/rb"
RUN=""
for _ in $(seq 40); do
  sleep 6
  RUN=$(gh run list -R "$RS_REPO" --workflow record-net.yml --branch "$RB" --json databaseId,headSha \
    --jq "[.[] | select(.headSha == \"$HEAD_SHA\")] | first | .databaseId // empty")
  [ -n "$RUN" ] && break
done
[ -n "$RUN" ] || { say "the record-net run did not start"; exit 1; }
say "record-net run $RUN"

online() { vj devices | python3 -c "
import json,sys
d=json.load(sys.stdin); d=d.get('data',d)
for r in (d.get('devices',[]) if isinstance(d,dict) else []):
    if '$1' in (r.get('name'),r.get('commandName')) and (r.get('online') or r.get('status')=='online'):
        print(r.get('keyName') or r.get('commandName') or r.get('name')); sys.exit(0)
sys.exit(1)"; }
wait_online() { local end=$(( $(date +%s) + $2 )); until online "$1" >/dev/null; do
  [ "$(date +%s)" -lt "$end" ] || { say "$1 never came online"; return 1; }; sleep 5; done; }

# ---- 4. vps's side
wait_online ci-runner 900
sleep 20   # let the runner finish its own join recording before the link is shared
cp "$SELF/net/ssh-timing" "$V/work/ssh-timing"; chmod 755 "$V/work/ssh-timing"
cp "$SELF"/net/demos/vps-*.json "$V/work/"; chown -R $NOBODY:$NOBODY "$V/work"
recv() { ( cd "$V/work" && setpriv --reuid=$NOBODY --regid=$NOBODY --clear-groups --inh-caps=-all \
  env -i "${VENV[@]}" python3 "$L/lib/record.py" "$V/work/$1.json" "$V/work/$1.cast" ) || say "recording $1 incomplete"; }
recv vps-reach
recv vps-joinkeys
recv vps-ssh-timing

wait_online exit-box 600
wait_online laptop 600
EXIT=$(online exit-box)
r=0; vj grant laptop route:0.0.0.0/0 --on "$EXIT" >/dev/null || r=$?
if [ $r != 0 ] && [ $r != 17 ]; then
  LK=$(online laptop); r=0; vj grant "$LK" route:0.0.0.0/0 --on "$EXIT" >/dev/null || r=$?
fi
[ $r = 17 ] && phrase | as_vps "$L/tunlion" pending confirm --phrase-file - --yes >/dev/null
[ $r = 0 ] || [ $r = 17 ] || say "the exit route grant failed ($r)"
end=$(( $(date +%s) + 600 ))
until ls "$V/drop" | grep -q exit-done; do
  [ "$(date +%s)" -lt "$end" ] || { say "laptop never reported its exit recording"; break; }
  sleep 5
done
echo done > "$V/work/done"; chown $NOBODY "$V/work/done"
for d in ci-runner exit-box laptop; do as_vps "$L/tunlion" send "$V/work/done" --to "$d" >/dev/null 2>&1 || say "could not tell $d"; done

# ---- 5. the casts
gh run watch "$RUN" -R "$RS_REPO" --interval 30 >/dev/null 2>&1 || say "record-net run $RUN did not succeed"
rm -rf "$L/dl"; mkdir -p "$L/dl/casts"
for role in ci-runner laptop exit-box; do
  d=$L/dl/$role
  gh run download "$RUN" -R "$RS_REPO" -n "record-net-$role-$SHA" -D "$d" >/dev/null 2>&1 || { say "no casts from $role"; continue; }
  openssl pkeyutl -decrypt -inkey "$L/seal/k.pem" -pkeyopt rsa_padding_mode:oaep -in "$d/k.bin.enc" -out "$d/k.bin"
  openssl enc -d -aes-256-cbc -pbkdf2 -in "$d/casts.tgz.enc" -out "$d/casts.tgz" -pass file:"$d/k.bin"
  tar -C "$L/dl/casts" -xzf "$d/casts.tgz"
done
cp "$V"/work/vps-*.cast "$L/dl/casts/" 2>/dev/null || true
b1 "mkdir -p $B1OUT/raw/net/casts"
rsync -a "$L/dl/casts/"*.cast "$RS_B1:$B1OUT/raw/net/casts/" 2>/dev/null || true
rsync -a "$SELF/net/render.json" "$RS_B1:$B1OUT/raw/net/render.json"
b1 "cd $B1OUT/raw/net && sed -i 's#CASTS#$B1OUT/raw/net/casts#' render.json && \
    $RS_WORK/venv/bin/python $RS_WORK/scripts/lib/render_casts.py net $SHA $B1OUT render.json"
