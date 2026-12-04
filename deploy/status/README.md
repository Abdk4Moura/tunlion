# tunlion status page

A Cloudflare Worker that serves the public status page at
<https://status.tunlion.autumated.com> (also
<https://tunlion-status.muddy-wind-6911.workers.dev>).

## What it checks

Every minute (Cron Trigger), with an 8 second timeout per probe and one
retry before a failure counts:

| Check | How | Up when |
| --- | --- | --- |
| Signaling and API | `GET https://api.tunlion.autumated.com/health` | HTTP 200 |
| Relay | TCP to `turn.tunlion.autumated.com:443` with `connect()` and `secureTransport: "on"`, then a STUN Binding Request over the TLS stream | TLS handshake completes (certificate valid for the hostname) and coturn answers with a Binding Success |

The relay check proves the relay is reachable over TLS and that coturn is
answering on it. It is not a full TURN allocation and it does not test UDP,
because Workers cannot send UDP and the Worker holds no TURN credentials. The
page says so in its fine print.

## Routes

- `GET /` small server-rendered HTML page: overall state, current state per
  service with latency, a 90-day per-day uptime bar, and recent incidents
  with start time and duration ("down 2026-12-04 19:17 to 19:18 UTC (about
  1 min)").
  No scripts, no external requests, dark mode via `prefers-color-scheme`.
- `GET /api/status` the same data as JSON (CORS open).

Both are cached for 60 seconds.

## Storage

The state lives in one SQLite-backed Durable Object, `StatusStore` (binding
`STORE`, instance name `status`, code in `src/store.js`). The cron Worker runs
the probes, then makes one RPC call, `record(results, now)`, and the object
reads the state, applies the minute and writes it back. The page and
`/api/status` call `snapshot()`. The counting itself is in `src/ledger.js`,
which has no I/O.

Per service the state holds the latest result, a per-UTC-day tally
`[up minutes, total minutes, latency sum, latency samples]` for the last 90
days, and up to 50 incidents (`{start, end, error}` on minute boundaries,
`end` null while ongoing).

Each probe accounts for its own minute, so a down minute is never counted as
up, and a minute the cron did not run is a gap rather than up time. A failure
at 19:17 that passes again at 19:18 is a one-minute incident and one down
minute. An outage shorter than a minute can still fall between two probes. A
repeated cron run for a minute already recorded changes nothing.

Why a Durable Object and not KV: KV is eventually consistent, so the next
minute's read can miss the previous minute's write and lose a one-minute
outage. A Durable Object's storage is strongly consistent and one instance
handles one call at a time, so every run sees the run before it.

### Free plan budget

Durable Objects limits on the Workers Free plan (SQLite backend only), per
day unless noted, against what this uses:

| Limit | Free | Used | Margin |
| --- | --- | --- | --- |
| Requests | 100,000 | 1,440 cron calls + 1 per page or API view | 3x holds up to about 31,900 views a day |
| Rows written | 100,000 | 1,440 (one `put` of one key a minute) + 1 once at seeding | 69x |
| Rows read | 5,000,000 | 1,440 + 1 per view | over 1,000x |
| Duration | 13,000 GB-s | under 180 GB-s (see below) | over 70x |
| Stored data | 5 GB total | a few tens of KB | huge |

Duration is billed at 128 MB while the object is active. It holds no
WebSockets or timers, so it can hibernate between calls and is billed only for
the call itself, a few milliseconds, because the probes run in the Worker, not
in the object. Even at a full second per call: 1,440 s x 0.125 GB = 180 GB-s.

Page views are also Worker requests (100,000 a day on Free, shared with the
cron's 1,440), so that limit is reached no later than the object's. Both pages
send `cache-control: max-age=60`.

Writing every minute fits with that much room, so there is no checkpoint
scheme: one row written a minute.

### Migration from KV

Before this, the state was one KV key, `state`, written every 5 minutes. On
its first call the object reads that key once (binding `STATUS`), converts
its per-day check counts to minutes (one check stood for 5 minutes), and
stores the result. Nothing writes to KV any more; the namespace and binding
can be removed once the object is seeded. `wrangler.toml` has the
`[[migrations]]` entry with `new_sqlite_classes = ["StatusStore"]`.

A result older than 5 minutes is shown as "Unknown", so a stalled cron
cannot keep showing green.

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

The counting logic and the Durable Object (with a stand-in for its storage)
have node tests, no install needed:

```sh
npm test
```

Against the real runtime:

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
longer (timeout plus retry) before the result lands in the Durable Object.
