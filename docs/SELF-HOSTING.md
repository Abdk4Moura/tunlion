# Self-Hosting Tunlion

This guide walks through running your own Tunlion signaling server (`api` + `redis`) and optional TURN relay (`coturn`) on a Linux server using Docker Compose.

Your signaling server only introduces peers during pairing and connection setup. All file transfers, shells, port forwards, and mounts stay end-to-end encrypted between your devices.

## 1. Prerequisites

- A Linux VPS or server with a public IPv4 address
- Docker and Docker Compose v2 (`docker compose version`)
- A domain name with DNS records pointing to your server:
  - `signal.example.com` -> `A` record to `<YOUR_SERVER_IP>` (for the signaling API and web app)
  - `turn.example.com` -> `A` record to `<YOUR_SERVER_IP>` (only if you also run the TURN relay)
- Firewall ports open:
  - `80/tcp` and `443/tcp` (HTTPS + WebSocket signaling via your reverse proxy)
  - `3478/tcp` and `3478/udp` (STUN/TURN, if running `coturn`)
  - `49152-65535/udp` (TURN relay media ports, if running `coturn`)

## 2. Clone and configure `.env`

```sh
git clone https://github.com/Abdk4Moura/tunlion.git
cd tunlion/deploy
cp .env.example .env
```

Generate two random secrets:

```sh
openssl rand -hex 32   # use for FIL_SECRET
openssl rand -hex 32   # use for FIL_TURN_SECRET
```

Edit `deploy/.env` and set your own domain, public IP, and secrets:

```dotenv
FIL_ASYNC_MODE=eventlet
FIL_SECRET=<your-first-random-hex-secret>
FIL_CORS_ORIGINS=https://signal.example.com
FIL_REDIS_URL=redis://redis:6379/0

FIL_TURN_SECRET=<your-second-random-hex-secret>
FIL_TURN_HOST=turn:<YOUR_SERVER_IP>:3478,turns:turn.example.com:443?transport=tcp
FIL_TURN_TTL=21600
TURN_REALM=turn.example.com
DROPLET_IP=<YOUR_SERVER_IP>
```

## 3. Bind `api` to localhost and put TLS in front

`deploy/docker-compose.yml` keeps `api` internal on port `8000` so a reverse proxy on the host can terminate TLS. Create `deploy/docker-compose.override.yml` to publish `api` on loopback only:

```yaml
services:
  api:
    ports:
      - "127.0.0.1:8000:8000"
    environment:
      FIL_TRUSTED_PROXIES: "127.0.0.1"
```

Then configure a reverse proxy with automatic TLS (for example, Caddy in `/etc/caddy/Caddyfile`):

```caddyfile
signal.example.com {
    reverse_proxy 127.0.0.1:8000
}
```

Caddy automatically obtains a Let's Encrypt certificate and proxies both HTTPS and `/socket.io/` WebSockets to `127.0.0.1:8000`.

### Optional: TLS certs for `coturn`

If you run `coturn` for relayed connections across strict NATs, place a TLS certificate and private key for `turn.example.com` at `deploy/coturn/cert.pem` and `deploy/coturn/pkey.pem` (readable by UID `65534`), or copy your Let's Encrypt certs there. Note that `coturn` listens on `443` for `turns:` when enabled; if your reverse proxy also binds `443` on the same IP, either omit the `turns:...:443` entry from `FIL_TURN_HOST` (leaving `turn:<YOUR_SERVER_IP>:3478`) or bind Caddy and `coturn` to separate IPs.

## 4. Start the stack

Start `api` and `redis` (plus `coturn` if you configured its certs and firewall ports):

```sh
cd /path/to/tunlion/deploy
docker compose up -d --build api redis
# Or, with the TURN relay:
# docker compose up -d --build api redis coturn
```

Verify the server responds:

```sh
curl -sf http://127.0.0.1:8000/api/health
curl -sf https://signal.example.com/api/health
curl -sf https://signal.example.com/api/config
```

`/api/health` returns `{"ok":true,...}` and `/api/config` returns your STUN/TURN configuration with fresh time-limited credentials.

## 5. Point Tunlion clients at your server

### CLI

Set `TUNLION_SERVER` in your shell before running `tunlion` commands:

```sh
export TUNLION_SERVER=https://signal.example.com
tunlion up --detach
tunlion add --for device --name laptop --allow shell --via code
```

Any peer joining with `tunlion join <code>` or `tunlion send` should also set `TUNLION_SERVER=https://signal.example.com`.

### Browser app (optional)

To serve your own copy of the browser app pointed at your signaling server:

```sh
cd /path/to/tunlion/frontend
npm ci
VITE_TUNLION_API=https://signal.example.com npm run build
```

Serve `frontend/dist` as static files from `https://signal.example.com` (with fallback to `index.html` for SPA routes).
