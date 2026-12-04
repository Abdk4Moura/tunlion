// Run with: npm test   (from deploy/status)
import { test } from "node:test";
import assert from "node:assert/strict";
import { MINUTE, TRANSITION_WRITES_PER_DAY, applyRun, emptyState } from "../src/ledger.js";

const DAY0 = Date.parse("2026-12-04T00:00:00Z");
const at = (hhmm) => DAY0 + (Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3))) * MINUTE;

// Simulates one cron run per minute over [from, to] inclusive. `down(t)`
// says whether the api probe fails at minute t. Each run starts from what
// was last written, as the Worker does.
function simulate(from, to, down = () => false, state = emptyState()) {
  let stored = JSON.stringify(state);
  let writes = 0;
  for (let t = from; t <= to; t += MINUTE) {
    const s = JSON.parse(stored);
    const ok = !down(t);
    const results = [
      ["api", ok ? { ok, latencyMs: 40 } : { ok, latencyMs: 8000, error: "HTTP 502" }],
      ["relay", { ok: true, latencyMs: 60 }],
    ];
    if (applyRun(s, results, t + 1234, 90).write) {
      stored = JSON.stringify(s);
      writes += 1;
    }
  }
  return { state: JSON.parse(stored), writes };
}

const fullDay = (fn) => simulate(DAY0, DAY0 + 86400000, fn);

test("a steady day is 1,440 up minutes from 289 checkpoint writes", () => {
  const { state, writes } = fullDay();
  for (const id of ["api", "relay"]) {
    const [up, total, , samples] = state.checks[id].days["2026-12-04"];
    assert.equal(up, 1440);
    assert.equal(total, 1440);
    assert.equal(samples, 288);
    assert.deepEqual(state.checks[id].incidents, []);
  }
  // 00:00 through the next 00:00 inclusive.
  assert.equal(writes, 289);
});

test("a 1-minute outage at 19:17 is exactly 1 down minute", () => {
  const { state, writes } = fullDay((t) => t === at("19:17"));
  const api = state.checks.api;
  assert.deepEqual(api.days["2026-12-04"].slice(0, 2), [1439, 1440]);
  assert.deepEqual(api.incidents, [{ start: at("19:17"), end: at("19:18"), error: "HTTP 502" }]);
  assert.deepEqual(state.checks.relay.days["2026-12-04"].slice(0, 2), [1440, 1440]);
  // One write when it went down, one when it came back.
  assert.equal(writes, 289 + 2);
});

test("an outage across a checkpoint counts every down minute once", () => {
  // Down 19:18, 19:19, 19:20, 19:21 (the 19:20 checkpoint falls inside).
  const { state, writes } = fullDay((t) => t >= at("19:18") && t < at("19:22"));
  assert.deepEqual(state.checks.api.days["2026-12-04"].slice(0, 2), [1436, 1440]);
  assert.equal(state.checks.api.incidents.length, 1);
  assert.equal(writes, 289 + 2);
});

test("a change on a checkpoint minute shares the checkpoint write", () => {
  const { state, writes } = fullDay((t) => t === at("19:20"));
  assert.deepEqual(state.checks.api.days["2026-12-04"].slice(0, 2), [1439, 1440]);
  assert.equal(writes, 289 + 1);
});

test("an outage over midnight splits between the two days", () => {
  const { state } = simulate(at("23:00"), DAY0 + 86400000 + 60 * MINUTE, (t) =>
    t >= at("23:58") && t < DAY0 + 86400000 + 3 * MINUTE,
  );
  const days = state.checks.api.days;
  assert.deepEqual(days["2026-12-04"].slice(0, 2), [58, 60]);
  assert.deepEqual(days["2026-12-05"].slice(0, 2), [57, 60]);
});

test("a cron gap is not counted as up", () => {
  const { state } = simulate(at("10:00"), at("10:00"));
  // Next run two hours later: only the last 30 minutes are counted.
  const s = state;
  applyRun(s, [["api", { ok: true, latencyMs: 1 }], ["relay", { ok: true, latencyMs: 1 }]], at("12:00"), 90);
  assert.deepEqual(s.checks.api.days["2026-12-04"].slice(0, 2), [30, 30]);
});

test("flapping stays inside the daily write budget", () => {
  // Down every other minute all day: the worst case.
  const { writes, state } = fullDay((t) => (t / MINUTE) % 2 === 1);
  assert.ok(writes <= 289 + TRANSITION_WRITES_PER_DAY, `writes ${writes}`);
  assert.ok(writes < 1000);
  const [up, total] = state.checks.api.days["2026-12-04"];
  assert.equal(total, 1440);
  assert.ok(up <= 720, `up ${up} must not exceed the real up minutes`);
});

test("version 1 day tallies convert from checks to minutes", () => {
  const s = { version: 1, checks: { api: { last: null, days: { "2026-12-04": [200, 228, 8000] } } } };
  const { state } = simulate(at("19:00"), at("19:05"), () => false, s);
  assert.deepEqual(state.checks.api.days["2026-12-04"].slice(0, 2), [1005, 1145]);
});
