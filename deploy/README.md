# Deploying Tunlion

Split deploy, tuned for a **shared droplet that also runs other important
services**: nothing binds the host's public web ports, the image is built in CI
(no build load on the droplet), every container is resource-capped, and the api
scales up/down in seconds.

- **Frontend**: static, served by the Cloudflare Worker `filament` (`tunlion.autumated.com`).
- **API** — Flask signaling, reached via a **Cloudflare Tunnel** (no open ports).
- **Redis** — shared room registry + Socket.IO message queue (lets the api scale).
- **coturn** — self-hosted STUN/TURN (`turn.tunlion.autumated.com:3478`).

```
   browser ───── static SPA ─────► Worker filament (tunlion.autumated.com)
      │
      │  REST + Socket.IO          ┌─────────── droplet (<DROPLET_IP>) ───────────┐
      │  api.filament.autumated.com│  cloudflared ──► api ×N ──► redis               │
      └───────► Cloudflare edge ───┼──(tunnel, no open ports)                        │
      │                            │                                                 │
      └──── WebRTC STUN/TURN ──────┼─► coturn :3478  (turn.tunlion.autumated.com)   │
                                   └─────────────────────────────────────────────────┘
       image built in CI → GHCR → droplet pulls (no build on the droplet)
```

## 0. DNS (Cloudflare)
- `api.filament.autumated.com` → **created automatically** by the tunnel. Don't make it.
- `turn.tunlion.autumated.com` → **A record → `<DROPLET_IP>`, DNS-only (grey
  cloud)**. The only manual record (UDP can't go through the tunnel).
- `tunlion.autumated.com` → a custom domain of the Worker `filament`.
- Firewall: open **`3478/tcp+udp`**, **`443/tcp+udp`** (TURN fallback) and
  **`49152-65535/udp`** (coturn relay range; it was 49160-49200 before 0.9.0) on the
  droplet / DO cloud firewall. Nothing else.

## 1. Cloudflare Tunnel (one-time)
Zero Trust → Networks → Tunnels → **Create a tunnel** (named, e.g. `tunlion`):
1. Add a **Public Hostname**: `api.filament.autumated.com` → type `HTTP` →
   URL `api:8000`. (That hostname is the api service on the droplet's compose
   network — cloudflared runs there.)
2. Copy the tunnel **token** → it goes in `.env` as `CF_TUNNEL_TOKEN`.

## 2. Bring the stack up on the droplet (one-time)
```bash
sudo git clone https://github.com/Abdk4Moura/tunlion.git /opt/tunlion
cd /opt/tunlion/deploy
cp .env.example .env
# edit .env: paste CF_TUNNEL_TOKEN, set FIL_SECRET + FIL_TURN_SECRET
# (openssl rand -hex 32 each). Domains + DROPLET_IP are already filled.
docker compose up -d
docker compose ps
```
This starts cloudflared + redis + coturn + 1 api. (api pulls from GHCR — make the
package public first, step 4, or `docker login ghcr.io` once.) Check:
- `curl https://api.filament.autumated.com/api/health` → `{"ok":true}`
- `/api/config` lists your `turn:` server with a fresh `username`/`credential`.

## 3. Frontend on the Cloudflare Worker `filament`
The site is the Worker named `filament` in `frontend/wrangler.jsonc`: it serves
the Vite build in `frontend/dist`, with SPA fallback for deep links, and
`tunlion.autumated.com` is its custom domain. To deploy it:
```
cd frontend
VITE_TUNLION_API=https://api.tunlion.autumated.com npm run build
npx wrangler deploy
```
`wrangler deploy` updates the Worker the config names. Keep that name
`filament` (`frontend/test/wrangler-name.test.mjs` fails otherwise): any other
name creates a separate Worker and the site stays as it was. Renaming it means
moving the custom domain to the new Worker first.

## 4. Auto-deploy the backend (GitHub Actions)
`.github/workflows/deploy-backend.yml` **builds the image in CI**, pushes it to
GHCR, then SSHes in to `docker compose pull api && up -d --no-deps api` — only
the tiny api container restarts; cloudflared/redis/coturn are untouched.

- Make the GHCR package **public** once: GitHub → your profile → Packages →
  `filament-api` → Package settings → Change visibility → Public. (Otherwise add
  `docker login ghcr.io` on the droplet with a PAT.)
- Repo secrets (Settings → Secrets and variables → Actions):

  | Secret | Value |
  |---|---|
  | `DROPLET_HOST` | `<DROPLET_IP>` |
  | `DROPLET_USER` | SSH user (e.g. `root`) |
  | `DROPLET_SSH_KEY` | a private deploy key (public half in droplet `authorized_keys`) |
  | `DEPLOY_PATH` | `/opt/tunlion` |
  | `DROPLET_PORT` | (optional) default `22` |

## 5. Scaling — fast, up or down
The api is **stateless behind Redis**, so add/remove replicas in seconds:
```bash
cd /opt/tunlion/deploy
./scale.sh 4      # 4 api replicas
./scale.sh 1      # back to one
```
cloudflared round-robins across replicas; any replica can serve any peer (Redis
shares room state + delivery). To resize a single container instead, bump
`API_CPUS`/`API_MEM` in `.env` and `docker compose up -d --no-deps api`.

**Reality check on what to scale:** signaling is *cheap* — it only relays small
SDP/ICE messages; the files themselves go peer-to-peer and never touch the
droplet. One eventlet worker handles thousands of concurrent connections, so the
api rarely needs replicas. The component that grows with usage is **coturn**
(it relays real media bytes for hard-NAT peers) — scale that with bandwidth /
more relay ports / additional coturn nodes.

For metric-driven *auto*scaling (CPU/conns trigger replica count), point a
controller at `./scale.sh`, or move to an orchestrator (Swarm/Nomad/k8s HPA) —
the Redis groundwork here makes the api ready for it.

## 6. Verify end-to-end
1. Open `https://tunlion.autumated.com` in two devices — tiles appear.
2. Send a file.
3. Route badge: `LAN` / `P2P` / `RELAY`. Force a relay across two networks to
   exercise coturn.
4. coturn: the [Trickle ICE tester](https://webrtc.github.io/samples/src/content/peerconnection/trickle-ice/)
   with your `turn:` URL + a username/credential from `/api/config` should yield
   a `relay` candidate.

## 7. Monitors (one-time, on the droplet)
The monitors take their alert recipient from `/etc/filament-monitor.env`
(the units' `EnvironmentFile`); it has no default in code, and the installer
refuses to run without it:
```bash
echo 'MONITOR_ALERT_TO=<alert recipient>' | sudo tee /etc/filament-monitor.env
sudo deploy/monitor/install-timers.sh          # install + enable + verify
deploy/monitor/install-timers.sh verify        # check only, any time
```
Two systemd timers:

| timer | every | what it catches |
|---|---|---|
| `filament-monitor.timer` | 3 min | signaling `/api/health` down or recovered |
| `filament-oom-shield.timer` | 5 min | production running without `oom_score_adj=-800` |

Both email via Resend (send-only key in `~/secret_keys/resend_api_key`).

**Run the installer, do not assume it ran.** The signaling units were added on
2026-06-27 and were still not installed on the droplet on 2026-08-04: no unit
file, nothing in `systemctl list-timers`, no cron entry, and a state file last
written by a hand-run. Being in the repo and being armed on the host are two
different facts and only one of them shows up in a diff. Same shape as the OOM
shield itself, where `oom_score_adj: -800` sat in `docker-compose.yml` while
every running container reported 0. `install-timers.sh verify` is the check; it
also catches the case where a timer is enabled and active but has no scheduled
next elapse, which `is-enabled` reports as fine.

The OOM monitor auto-applies `-800` when it finds production unshielded, and
alerts every time it has to. The fix only lasts as long as those processes: the
alert exists to ask why the shield went missing, not to announce that it is back.

## TURN reachability
Clients are handed the **raw droplet IP** for TURN (not the `turn.` hostname —
it's orange-clouded behind Cloudflare, which can't proxy TURN). coturn listens
on **:3478 and :443** (udp+tcp, public IP only via `--listening-ip`): the :443
fallback passes strict mobile/corporate networks that block odd ports. For the
full `turns:` (TLS-on-443) upgrade later: grey-cloud the `turn.` DNS record and
issue a cert for it.

## Resource caps & notes
- Every container is capped via `.env` (`API_MEM`, `COTURN_CPUS`, …). Defaults
  total well under what's free; raise them as load grows.
- The API runs gunicorn's **eventlet** worker (`gunicorn<24`, which still bundles
  it). eventlet logs a deprecation warning — harmless.
- TURN credentials are **ephemeral** (time-limited HMAC); the browser never holds
  a standing TURN password. Keep `FIL_TURN_SECRET` secret. `.env` is gitignored.
- coturn never gets the secret on its command line (where `ps` and
  `docker inspect` would show it). Compose passes `FIL_TURN_SECRET` in as a
  secret file, and `coturn/start.sh` renders `turnserver.conf` plus the
  `static-auth-secret` line into a mode 600 file on a tmpfs before it execs
  turnserver. Check after a deploy: `ps -eo args | grep [t]urnserver` shows no
  `--static-auth-secret`.
