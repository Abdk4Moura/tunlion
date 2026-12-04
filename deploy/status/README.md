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

One KV key, `state`, in the `tunlion-status` namespace (binding `STATUS`). Per
service it holds the latest written result, a per-UTC-day tally
`[up minutes, total minutes, latency sum, latency samples]` for the last 90
days, and up to 50 incidents (`{start, end, error}` on minute boundaries,
`end` null while ongoing). The bookkeeping lives in `src/ledger.js`, which has
no I/O.

### Write budget

Workers KV on the free plan allows 1,000 writes a day (and 100,000 reads).
Writing every minute would be 1,440, so a run reads the state once and writes
only when:

1. the minute is a multiple of 5 (a checkpoint). It adds the minutes since
   the previous checkpoint to the day tally: up minutes are the minutes
   elapsed minus the incident minutes overlapping that window, so a down
   minute is never counted as up. 1,440 / 5 = 288 writes a day.
2. a service changes state (up to down, or down to up). It is written in the
   same minute, so an incident's start is recorded within a minute. That is
   2 writes per incident (start and end), fewer when a change lands on a
   checkpoint or both services change in the same minute.

Expected: 288 + 2 per incident, so 288 on a quiet day and 290 with one
incident. Change-driven writes are capped at 600 a UTC day, so even a service
flapping every minute stays at or below 888. Past the cap a change waits for
the next checkpoint. Reads are 1,440 a day from the cron plus one per uncached
page view; cron runs count as 1,440 of the 100,000 requests a day.

An outage is counted in whole minutes, from the first failed probe to the
first passing one. A failure at 19:17 that passes again at 19:18 is one down
minute. An outage shorter than a minute can fall between two probes. A
checkpoint counts at most 30 minutes back, so a stalled cron leaves a gap
instead of counting unknown time as up. Version 1 tallies (checks every 5
minutes) are converted to minutes on read.

The stored result changes only on a write, so the page says "Checked every
minute" rather than a last-checked time. A result older than 15 minutes is
shown as "Unknown", so a stalled cron cannot keep showing green.

KV is eventually consistent: a read in another location can miss a write made
up to about a minute earlier. If the next run reads such a stale copy, it can
shift an incident's start or end by a minute or, for an outage that lasted a
single minute, miss it. The Worker keeps the last state it wrote in memory and
prefers it when the KV copy is older (`writtenAt`), which covers a reused
isolate, and logs `stale-read` when that happens. If those logs show it
matters, the fix is a Durable Object for the state, which is strongly
consistent and also on the free plan.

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

The counting logic has node tests (no install needed):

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
longer (timeout plus retry) before the result lands in KV.
