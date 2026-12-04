# tunlion status page

A Cloudflare Worker that serves the public status page at
<https://status.tunlion.autumated.com> (also
<https://tunlion-status.muddy-wind-6911.workers.dev>).

## What it checks

Every 5 minutes (Cron Trigger), with an 8 second timeout per probe and one
retry before a failure counts:

| Check | How | Up when |
| --- | --- | --- |
| Signaling and API | `GET https://api.filament.autumated.com/health` | HTTP 200 |
| Relay | TCP to `turn.filament.autumated.com:443` with `connect()` and `secureTransport: "on"`, then a STUN Binding Request over the TLS stream | TLS handshake completes (certificate valid for the hostname) and coturn answers with a Binding Success |

The relay check proves the relay is reachable over TLS and that coturn is
answering on it. It is not a full TURN allocation and it does not test UDP,
because Workers cannot send UDP and the Worker holds no TURN credentials. The
page says so in its fine print.

## Routes

- `GET /` small server-rendered HTML page: overall state, current state per
  service with last-checked time and latency, and a 90-day per-day uptime bar.
  No scripts, no external requests, dark mode via `prefers-color-scheme`.
- `GET /api/status` the same data as JSON (CORS open).

Both are cached for 60 seconds.

## Storage

One KV key, `state`, in the `tunlion-status` namespace (binding `STATUS`). It
holds each check's latest result and a per-UTC-day tally
`[checks up, checks total, latency sum of up checks]`. Days older than 90 are
dropped on every run, so the value stays a few KB. That is one KV write per
cron run (288 a day) and one read per uncached page view.

A check older than 20 minutes is shown as "Unknown" instead of its last state,
so a stalled cron cannot keep showing green.

## Deploy

Manual, like the frontend Worker:

```sh
cd deploy/status
CLOUDFLARE_API_TOKEN=$(cat ~/secret_keys/cloudflare_api_token) \
CLOUDFLARE_ACCOUNT_ID=$(cat ~/secret_keys/cloudflare_account_id) \
  npx wrangler deploy
```

The custom domain is declared in `wrangler.toml` (`custom_domain = true`), so
wrangler creates its DNS record and certificate.

## Local testing

```sh
npx wrangler dev --test-scheduled
curl 'http://localhost:8787/__scheduled'      # run the checks once
curl http://localhost:8787/api/status
```

Force a failure by pointing the probes somewhere wrong:

```sh
npx wrangler dev --test-scheduled \
  --var API_HEALTH_URL:https://nonexistent-host.invalid/health \
  --var RELAY_HOST:example.com
```

`example.com:443` completes TLS but does not speak STUN, so the relay shows
"Down" with "reply is not a STUN response". A failing run takes a few seconds
longer (timeout plus retry) before the result lands in KV.
