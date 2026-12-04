// Pure bookkeeping for the status page: no I/O, so it runs under plain node
// for the tests in ../test.
//
// The cron probes every minute but KV on the free plan allows 1,000 writes a
// day, so a run only writes when:
//   (a) the minute is a multiple of 5 (a checkpoint), which counts the
//       minutes since the previous checkpoint into the per-day tallies, or
//   (b) a service changed state (up to down or down to up), so an outage is
//       recorded within a minute with its start time.
//
// Outages are kept as incidents [start, end) on minute boundaries. A probe
// that fails at minute T opens an incident at T; the first probe that passes
// after it, at minute U, closes it at U. That counts U - T minutes as down.
// At a checkpoint the up minutes are the minutes elapsed minus the down
// minutes that overlap the window, so a down minute is never counted as up.

export const MINUTE = 60000;
const DAY = 86400000;
export const CHECKPOINT_EVERY_MIN = 5;
// A checkpoint never counts more than this many minutes back. If the cron
// stopped for longer, the gap is unknown, not up.
export const MAX_WINDOW_MS = 30 * MINUTE;
export const INCIDENT_CAP = 50;
// Hard ceiling on change-driven writes per UTC day, so a flapping service
// cannot push the total past the 1,000 free KV writes (288 checkpoints plus
// this stays at or below 888).
export const TRANSITION_WRITES_PER_DAY = 600;

export function dayKey(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

export function emptyState() {
  return { version: 2, checks: {} };
}

// Day tally: [up minutes, total minutes, latency sum, latency samples].
// Version 1 stored [checks up, checks total, latency sum of up checks] with
// one check every 5 minutes; convert those to minutes.
export function normDay(d) {
  if (!d) return [0, 0, 0, 0];
  if (d.length === 3) return [d[0] * 5, d[1] * 5, d[2], d[0]];
  return d;
}

function openIncident(check) {
  const last = check.incidents[check.incidents.length - 1];
  return last && last.end == null ? last : null;
}

// Down minutes of one service inside [a, b).
export function downMinutes(incidents, a, b) {
  let ms = 0;
  for (const inc of incidents) {
    const s = Math.max(a, inc.start);
    const e = Math.min(b, inc.end == null ? b : inc.end);
    if (e > s) ms += e - s;
  }
  return Math.min(b - a, ms) / MINUTE;
}

// Adds [a, b) to the day tallies, split at UTC midnight.
function countWindow(check, a, b) {
  let s = a;
  while (s < b) {
    const e = Math.min(b, (Math.floor(s / DAY) + 1) * DAY);
    const key = dayKey(s);
    const day = (check.days[key] = normDay(check.days[key]));
    const total = (e - s) / MINUTE;
    const down = downMinutes(check.incidents, s, e);
    day[0] += total - down;
    day[1] += total;
    s = e;
  }
}

// Applies one cron run to `state` (mutated in place).
// results: [[serviceId, { ok, latencyMs, error? }], ...]
// Returns { write, checkpoint, transitions } where `write` says whether the
// caller should put the state back to KV.
export function applyRun(state, results, now, historyDays) {
  const t = Math.floor(now / MINUTE) * MINUTE;
  const checkpoint = (t / MINUTE) % CHECKPOINT_EVERY_MIN === 0;
  const today = dayKey(t);
  state.checks ||= {};

  const transitions = [];
  for (const [id, result] of results) {
    const check = (state.checks[id] ||= { last: null, days: {}, incidents: [] });
    check.incidents ||= [];
    const open = openIncident(check);
    if (!result.ok && !open) {
      check.incidents.push({ start: t, end: null, error: result.error || "check failed" });
      transitions.push({ id, to: "down" });
    } else if (result.ok && open) {
      open.end = t;
      transitions.push({ id, to: "up" });
    }
  }

  const budget = state.transitionWrites && state.transitionWrites.day === today
    ? state.transitionWrites
    : { day: today, n: 0 };
  const transitionWrite = transitions.length > 0 && budget.n < TRANSITION_WRITES_PER_DAY;
  const write = checkpoint || transitionWrite;
  if (!write) return { write, checkpoint, transitions };

  const oldestDay = dayKey(t - (historyDays - 1) * DAY);
  const oldestMs = Date.parse(oldestDay + "T00:00:00Z");
  for (const [id, result] of results) {
    const check = state.checks[id];
    check.last = { ...result, at: new Date(t).toISOString() };
    if (checkpoint) {
      if (check.cp != null && check.cp < t) {
        countWindow(check, Math.max(check.cp, t - MAX_WINDOW_MS), t);
      }
      check.cp = t;
      if (result.ok) {
        const day = (check.days[today] = normDay(check.days[today]));
        day[2] += result.latencyMs;
        day[3] += 1;
      }
    }
    for (const key of Object.keys(check.days)) {
      if (key < oldestDay) delete check.days[key];
    }
    check.incidents = check.incidents
      .filter((inc) => inc.end == null || inc.end >= oldestMs)
      .slice(-INCIDENT_CAP);
  }
  if (transitions.length > 0 && !checkpoint) budget.n += 1;
  state.transitionWrites = budget;
  state.version = 2;
  state.writtenAt = new Date(t).toISOString();
  return { write, checkpoint, transitions };
}
