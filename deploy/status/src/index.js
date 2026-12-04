// tunlion status page.
//
// A Cron Trigger probes each hosted service every minute. GET / renders a
// small HTML page from the stored record and GET /api/status returns the same
// data as JSON.
//
// KV layout: one key, "state", holding every check's latest written result,
// a per-day tally (up minutes, total minutes, latency sum, latency samples)
// for the last 90 UTC days, and recent incidents. A run writes only on a
// 5-minute checkpoint or when a service changes state (see ledger.js), which
// keeps it inside the 1,000 free KV writes a day.

import { connect } from "cloudflare:sockets";
import { MINUTE, applyRun, dayKey, emptyState, normDay } from "./ledger.js";

const STATE_KEY = "state";
const HISTORY_DAYS = 90;
// The stored result is rewritten at least every 5 minutes. One older than
// this is shown as "unknown" rather than trusted.
const STALE_MS = 15 * 60 * 1000;
const RECENT_INCIDENTS = 10;

// The last state this isolate wrote. KV is eventually consistent, so a read
// in the next minute can miss that write; when the isolate is reused (common
// for a cron in one location) this copy wins if it is newer.
let lastWritten = null;

const SERVICES = [
  {
    id: "api",
    name: "Signaling and API",
    detail: (env) => new URL(env.API_HEALTH_URL).host,
    probe: probeApi,
  },
  {
    id: "relay",
    name: "Relay (TURN over TLS)",
    detail: (env) => `${env.RELAY_HOST}:${env.RELAY_PORT}`,
    probe: probeRelay,
  },
];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    if (url.pathname === "/" || url.pathname === "/index.html") {
      const view = buildView(await loadState(env), env, Date.now());
      return new Response(request.method === "HEAD" ? null : renderPage(view), {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "public, max-age=60",
          "content-security-policy":
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
        },
      });
    }
    if (url.pathname === "/api/status") {
      const view = buildView(await loadState(env), env, Date.now());
      return new Response(request.method === "HEAD" ? null : JSON.stringify(view, null, 2), {
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "public, max-age=60",
          "access-control-allow-origin": "*",
          "x-content-type-options": "nosniff",
        },
      });
    }
    return new Response("Not found", { status: 404 });
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(runChecks(env, controller.scheduledTime || Date.now()));
  },
};

// ---------------------------------------------------------------- probes

async function runChecks(env, now) {
  const timeoutMs = Number(env.PROBE_TIMEOUT_MS) || 8000;
  const results = await Promise.all(
    SERVICES.map(async (svc) => [svc.id, await probeWithRetry(svc.probe, env, timeoutMs)]),
  );
  // One read per run, after the probes, so it is as fresh as it can be.
  let state = await loadState(env);
  if (lastWritten && (state.writtenAt || "") < lastWritten.writtenAt) {
    console.log(JSON.stringify({ event: "stale-read", read: state.writtenAt || null, local: lastWritten.writtenAt }));
    state = JSON.parse(lastWritten.json);
  }
  const run = applyRun(state, results, now, HISTORY_DAYS);
  if (run.write) {
    const json = JSON.stringify(state);
    await env.STATUS.put(STATE_KEY, json);
    lastWritten = { writtenAt: state.writtenAt, json };
  }
  console.log(
    JSON.stringify({
      event: "checks",
      at: new Date(now).toISOString(),
      wrote: run.write,
      checkpoint: run.checkpoint,
      transitions: run.transitions,
      results: Object.fromEntries(results),
    }),
  );
  return state;
}

// One quick retry so a single dropped packet does not paint a red day.
async function probeWithRetry(probe, env, timeoutMs) {
  const first = await probe(env, timeoutMs);
  if (first.ok) return first;
  await new Promise((r) => setTimeout(r, 2000));
  const second = await probe(env, timeoutMs);
  return second.ok ? second : { ...second, error: second.error || first.error };
}

async function probeApi(env, timeoutMs) {
  const started = Date.now();
  try {
    const res = await fetch(env.API_HEALTH_URL, {
      method: "GET",
      redirect: "manual",
      cache: "no-store",
      headers: { "user-agent": "tunlion-status/1 (+https://status.tunlion.autumated.com)" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    // Drain the body so the connection is released.
    await res.arrayBuffer();
    const latencyMs = Date.now() - started;
    if (res.status === 200) return { ok: true, latencyMs };
    return { ok: false, latencyMs, error: `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, latencyMs: Date.now() - started, error: errorText(err, timeoutMs) };
  }
}

// Opens TCP to the relay, completes a TLS handshake, then sends a STUN
// Binding Request through the tunnel and waits for a Binding Success
// response. Getting a valid reply proves the handshake finished and coturn
// is answering. It is not a TURN allocation: Workers cannot send UDP and we
// hold no TURN credentials here.
async function probeRelay(env, timeoutMs) {
  const started = Date.now();
  const port = Number(env.RELAY_PORT) || 443;
  let socket;
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("timeout")), timeoutMs);
  });
  try {
    socket = connect({ hostname: env.RELAY_HOST, port }, { secureTransport: "on" });
    await Promise.race([socket.opened, deadline]);

    const txId = crypto.getRandomValues(new Uint8Array(12));
    const request = new Uint8Array(20);
    const dv = new DataView(request.buffer);
    dv.setUint16(0, 0x0001); // Binding Request
    dv.setUint16(2, 0); // no attributes
    dv.setUint32(4, 0x2112a442); // magic cookie
    request.set(txId, 8);

    const writer = socket.writable.getWriter();
    await Promise.race([writer.write(request), deadline]);
    writer.releaseLock();

    const header = await Promise.race([readBytes(socket.readable, 20), deadline]);
    const hv = new DataView(header.buffer, header.byteOffset, 20);
    const type = hv.getUint16(0);
    const cookieOk = hv.getUint32(4) === 0x2112a442;
    const txOk = header.subarray(8, 20).every((b, i) => b === txId[i]);
    const latencyMs = Date.now() - started;
    if (!cookieOk || !txOk) return { ok: false, latencyMs, error: "reply is not a STUN response" };
    if (type !== 0x0101) return { ok: false, latencyMs, error: `STUN reply type 0x${type.toString(16)}` };
    return { ok: true, latencyMs };
  } catch (err) {
    return { ok: false, latencyMs: Date.now() - started, error: errorText(err, timeoutMs) };
  } finally {
    clearTimeout(timer);
    try {
      socket && socket.close();
    } catch {
      // already closed
    }
  }
}

async function readBytes(readable, n) {
  const reader = readable.getReader();
  const out = new Uint8Array(n);
  let got = 0;
  try {
    while (got < n) {
      const { value, done } = await reader.read();
      if (done) throw new Error("connection closed before a reply");
      const take = Math.min(value.byteLength, n - got);
      out.set(value.subarray(0, take), got);
      got += take;
    }
    return out;
  } finally {
    reader.releaseLock();
  }
}

function errorText(err, timeoutMs) {
  const name = err && err.name;
  if (name === "TimeoutError" || name === "AbortError" || (err && err.message === "timeout")) {
    return `no answer within ${timeoutMs} ms`;
  }
  const msg = String((err && err.message) || err);
  // The runtime reports DNS and connect failures as opaque or misleading text.
  if (/internal error|cannot connect|proxy request failed/i.test(msg)) return "could not connect (DNS or network error)";
  return msg.slice(0, 200);
}

// ---------------------------------------------------------------- state

async function loadState(env) {
  const state = await env.STATUS.get(STATE_KEY, "json");
  return state && state.checks ? state : emptyState();
}

function buildView(state, env, now) {
  const services = SERVICES.map((svc) => {
    const check = state.checks[svc.id] || { last: null, days: {}, incidents: [] };
    const last = check.last;
    let status = "unknown";
    if (last && now - Date.parse(last.at) <= STALE_MS) status = last.ok ? "up" : "down";

    const days = [];
    let up = 0;
    let total = 0;
    for (let i = HISTORY_DAYS - 1; i >= 0; i--) {
      const date = dayKey(now - i * 86400000);
      const d = check.days[date] && normDay(check.days[date]);
      if (d && d[1] > 0) {
        up += d[0];
        total += d[1];
        days.push({
          date,
          upMinutes: d[0],
          totalMinutes: d[1],
          uptime: round(d[0] / d[1]),
          avgLatencyMs: d[3] ? Math.round(d[2] / d[3]) : null,
        });
      } else {
        days.push({ date, upMinutes: 0, totalMinutes: 0, uptime: null, avgLatencyMs: null });
      }
    }
    return {
      id: svc.id,
      name: svc.name,
      target: svc.detail(env),
      status,
      lastRecordedAt: last ? last.at : null,
      latencyMs: last ? last.latencyMs : null,
      error: last && !last.ok ? last.error || "check failed" : null,
      uptime90d: total ? round(up / total) : null,
      days,
      incidents: (check.incidents || []).map((inc) => incidentView(inc, now)),
    };
  });
  const incidents = services
    .flatMap((s) => s.incidents.map((inc) => ({ service: s.name, ...inc })))
    .sort((a, b) => (a.start < b.start ? 1 : a.start > b.start ? -1 : 0))
    .slice(0, RECENT_INCIDENTS);
  const statuses = services.map((s) => s.status);
  const overall = statuses.includes("down")
    ? "degraded"
    : statuses.every((s) => s === "up")
      ? "operational"
      : "unknown";
  return { generatedAt: new Date(now).toISOString(), checkEveryMinutes: 1, overall, services, incidents };
}

function incidentView(inc, now) {
  const end = inc.end == null ? null : inc.end;
  return {
    start: new Date(inc.start).toISOString(),
    end: end == null ? null : new Date(end).toISOString(),
    ongoing: end == null,
    minutes: Math.max(1, Math.round(((end == null ? now : end) - inc.start) / MINUTE)),
    error: inc.error || null,
  };
}

function round(x) {
  return Math.round(x * 100000) / 100000;
}

// ---------------------------------------------------------------- page

const OVERALL_TEXT = {
  operational: "All systems operational",
  degraded: "Some systems are down",
  unknown: "Status unknown, waiting for fresh checks",
};
const STATUS_TEXT = { up: "Up", down: "Down", unknown: "Unknown" };

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function pct(x) {
  if (x === null) return "no data";
  const p = x * 100;
  return `${p >= 99.995 ? "100" : p.toFixed(2)}%`;
}

function duration(minutes) {
  if (minutes < 60) return `about ${minutes} min`;
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  if (h < 48) return m ? `about ${h} h ${m} min` : `about ${h} h`;
  return `about ${Math.round(h / 24)} days`;
}

// "2026-12-04 19:17"
function utcMinute(iso) {
  return iso.slice(0, 16).replace("T", " ");
}

function renderIncident(inc) {
  const start = utcMinute(inc.start);
  let text;
  if (inc.ongoing) {
    text = `down since ${start} UTC (ongoing, ${duration(inc.minutes)} so far)`;
  } else {
    const end = utcMinute(inc.end);
    const endText = end.slice(0, 10) === start.slice(0, 10) ? end.slice(11) : end;
    text = `down ${start} to ${endText} UTC (${duration(inc.minutes)})`;
  }
  const err = inc.error ? ` <span class="why">${esc(inc.error)}</span>` : "";
  return `<li><strong>${esc(inc.service)}</strong>: ${esc(text)}${err}</li>`;
}

function renderIncidents(view) {
  const body = view.incidents.length
    ? `<ul class="inc">${view.incidents.map(renderIncident).join("")}</ul>`
    : `<p class="meta">No incidents recorded in the last ${HISTORY_DAYS} days.</p>`;
  return `<section class="svc" aria-labelledby="h-incidents">
  <h2 id="h-incidents">Recent incidents</h2>
  ${body}
</section>`;
}

function dayClass(d) {
  if (d.uptime === null) return "none";
  if (d.uptime >= 0.999) return "up";
  if (d.uptime >= 0.95) return "part";
  return "down";
}

function renderService(s) {
  const checked = s.lastRecordedAt ? "Checked every minute" : "Not checked yet";
  const latency = s.status === "up" && s.latencyMs !== null ? `, ${s.latencyMs} ms` : "";
  const err = s.error && s.status === "down" ? `<p class="err">${esc(s.error)}</p>` : "";
  const bars = s.days
    .map((d) => {
      const label =
        d.uptime === null
          ? `${d.date}: no data`
          : `${d.date}: ${pct(d.uptime)} up (${d.upMinutes} of ${d.totalMinutes} minutes)` +
            (d.avgLatencyMs !== null ? `, average ${d.avgLatencyMs} ms` : "");
      return `<li class="b ${dayClass(d)}" title="${esc(label)}"><span class="sr">${esc(label)}</span></li>`;
    })
    .join("");
  return `<section class="svc" aria-labelledby="h-${s.id}">
  <div class="row">
    <h2 id="h-${s.id}">${esc(s.name)}</h2>
    <span class="pill ${s.status}"><span class="dot" aria-hidden="true"></span>${STATUS_TEXT[s.status]}</span>
  </div>
  <p class="meta"><code>${esc(s.target)}</code> · ${checked}${esc(latency)}</p>
  ${err}
  <ol class="bars" aria-label="Daily uptime, last ${HISTORY_DAYS} days, oldest first">${bars}</ol>
  <div class="axis" aria-hidden="true"><span>${HISTORY_DAYS} days ago</span><span>${esc(pct(s.uptime90d))} uptime</span><span>Today</span></div>
</section>`;
}

function renderPage(view) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>tunlion status</title>
<meta name="description" content="Live status of tunlion's hosted signaling and relay services.">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Ccircle cx='8' cy='8' r='6' fill='%2322a06b'/%3E%3C/svg%3E">
<style>
:root{--bg:#f7f7f5;--card:#fff;--fg:#1b1d21;--muted:#5d636e;--line:#e2e3e0;--up:#1f9d63;--part:#c98a12;--down:#d0413b;--none:#d9dbd7;--up-bg:#e5f5ec;--down-bg:#fbe9e8;--unk-bg:#eeeeec}
@media (prefers-color-scheme:dark){:root{--bg:#111316;--card:#1a1d21;--fg:#e8e9eb;--muted:#9aa1ab;--line:#2a2e34;--up:#34c17f;--part:#e0a83a;--down:#f06a63;--none:#33373d;--up-bg:#173326;--down-bg:#3a1d1c;--unk-bg:#26292e}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:720px;margin:0 auto;padding:32px 16px 48px}
header h1{font-size:1.25rem;margin:0 0 4px}
header a{color:inherit}
.overall{margin:16px 0 24px;padding:14px 16px;border-radius:10px;font-weight:600;background:var(--unk-bg)}
.overall.operational{background:var(--up-bg)}
.overall.degraded{background:var(--down-bg)}
.svc{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:16px}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px}
h2{font-size:1.05rem;margin:0}
.pill{display:inline-flex;align-items:center;gap:6px;font-weight:600;font-size:.9rem;white-space:nowrap}
.dot{width:10px;height:10px;border-radius:50%;background:var(--none)}
.up .dot{background:var(--up)}.down .dot{background:var(--down)}
.meta{color:var(--muted);font-size:.875rem;margin:4px 0 12px;overflow-wrap:anywhere}
code{font:.85em ui-monospace,SFMono-Regular,Menlo,monospace}
.err{color:var(--down);font-size:.875rem;margin:-6px 0 12px}
.bars{display:flex;gap:2px;height:34px;list-style:none;margin:0;padding:0}
.b{flex:1;border-radius:2px;background:var(--none);min-width:0}
.b.up{background:var(--up)}.b.part{background:var(--part)}.b.down{background:var(--down)}
.axis{display:flex;justify-content:space-between;color:var(--muted);font-size:.75rem;margin-top:6px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.legend{display:flex;flex-wrap:wrap;gap:14px;color:var(--muted);font-size:.8rem;margin:0 0 20px;padding:0;list-style:none}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.inc{margin:8px 0 0;padding:0 0 0 18px;font-size:.9rem}
.inc li{margin:4px 0}
.why{display:block;color:var(--muted);font-size:.8rem}
footer{color:var(--muted);font-size:.8rem}
footer p{margin:0 0 8px}
@media (max-width:480px){.bars{gap:1px;height:30px}.b{border-radius:1px}}
</style>
</head>
<body>
<main>
<header>
<h1><a href="https://tunlion.autumated.com">tunlion</a> status</h1>
</header>
<p class="overall ${view.overall}" role="status">${OVERALL_TEXT[view.overall]}</p>
${view.services.map(renderService).join("\n")}
<ul class="legend" aria-label="Legend">
<li><i style="background:var(--up)"></i>99.9% or more</li>
<li><i style="background:var(--part)"></i>95 to 99.9%</li>
<li><i style="background:var(--down)"></i>Below 95%</li>
<li><i style="background:var(--none)"></i>No data</li>
</ul>
${renderIncidents(view)}
<footer>
<p>Checks run every minute from Cloudflare's network. Days are UTC. A failed check is retried once before it counts as down, and an outage is counted in whole minutes from the first failed check to the first passing one. An outage shorter than a minute can fall between two checks.</p>
<p>The signaling check requests <code>/health</code> and expects HTTP 200. The relay check opens TCP to port 443, completes a TLS handshake and gets an answer to a STUN binding request over it. That shows the relay is reachable over TLS and responding. It is not a full TURN allocation, and relaying over UDP is not tested, since Workers cannot send UDP.</p>
<p>Page generated <time datetime="${view.generatedAt}">${view.generatedAt.replace("T", " ").slice(0, 19)} UTC</time>. Machine-readable: <a href="/api/status">/api/status</a>.</p>
</footer>
</main>
</body>
</html>`;
}
