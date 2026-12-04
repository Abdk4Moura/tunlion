// Pure bookkeeping for the status page: no I/O, so it runs under plain node
// for the tests in ../test. The StatusStore Durable Object (store.js) calls
// it once a minute with that minute's probe results and saves the result.
//
// Each probe accounts for its own minute: the per-day tally adds one total
// minute and, if the probe passed, one up minute. A down minute is therefore
// never counted as up, and a minute with no probe (the cron did not run) is
// a gap, not up time.
//
// Outages are kept as incidents [start, end) on minute boundaries. A probe
// that fails at minute T opens an incident at T; the first probe that passes
// after it, at minute U, closes it at U. A failure at 19:17 that passes again
// at 19:18 is a one-minute incident and one down minute.

export const MINUTE = 60000;
const DAY = 86400000;
export const INCIDENT_CAP = 50;

export function dayKey(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

export function emptyState() {
  return { version: 3, lastMinute: null, checks: {} };
}

// Day tally: [up minutes, total minutes, latency sum, latency samples].
// Version 1 (KV, one check every 5 minutes) stored
// [checks up, checks total, latency sum of up checks]; convert to minutes.
export function normDay(d) {
  if (!d) return [0, 0, 0, 0];
  if (d.length === 3) return [d[0] * 5, d[1] * 5, d[2], d[0]];
  return d;
}

// Builds the first Durable Object state from the old KV record (or nothing).
export function seedFrom(old) {
  const state = emptyState();
  if (!old || !old.checks) return state;
  for (const [id, check] of Object.entries(old.checks)) {
    const days = {};
    for (const [key, d] of Object.entries(check.days || {})) days[key] = normDay(d);
    state.checks[id] = { last: check.last || null, days, incidents: check.incidents || [] };
  }
  return state;
}

// Applies one minute's probe results to `state` (mutated in place).
// results: [[serviceId, { ok, latencyMs, error? }], ...]
// Returns { recorded, transitions }. `recorded` is false when this minute
// was already recorded (a repeated or late cron run), and nothing changes.
export function applyRun(state, results, now, historyDays) {
  const t = Math.floor(now / MINUTE) * MINUTE;
  if (state.lastMinute != null && t <= state.lastMinute) return { recorded: false, transitions: [] };
  state.lastMinute = t;
  state.checks ||= {};
  const today = dayKey(t);
  const oldestDay = dayKey(t - (historyDays - 1) * DAY);
  const oldestMs = Date.parse(oldestDay + "T00:00:00Z");

  const transitions = [];
  for (const [id, result] of results) {
    const check = (state.checks[id] ||= { last: null, days: {}, incidents: [] });
    check.incidents ||= [];
    const prev = check.incidents[check.incidents.length - 1];
    const open = prev && prev.end == null ? prev : null;
    if (!result.ok && !open) {
      check.incidents.push({ start: t, end: null, error: result.error || "check failed" });
      transitions.push({ id, to: "down" });
    } else if (result.ok && open) {
      open.end = t;
      transitions.push({ id, to: "up" });
    }

    check.last = { ...result, at: new Date(t).toISOString() };
    const day = (check.days[today] = normDay(check.days[today]));
    day[1] += 1;
    if (result.ok) {
      day[0] += 1;
      day[2] += result.latencyMs;
      day[3] += 1;
    }

    for (const key of Object.keys(check.days)) {
      if (key < oldestDay) delete check.days[key];
    }
    check.incidents = check.incidents
      .filter((inc) => inc.end == null || inc.end >= oldestMs)
      .slice(-INCIDENT_CAP);
  }
  return { recorded: true, transitions };
}
