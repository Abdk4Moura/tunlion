// Run with: npm test   (from deploy/status)
import { test } from "node:test";
import assert from "node:assert/strict";
import { register } from "node:module";
import { MINUTE, applyRun, emptyState, seedFrom } from "../src/ledger.js";

// store.js imports "cloudflare:workers", which only exists in workerd.
// Map it to a minimal DurableObject base class for these tests.
const base = "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }";
register(
  "data:text/javascript," +
    encodeURIComponent(`export async function resolve(specifier, context, next) {
      if (specifier === "cloudflare:workers") {
        return { url: "data:text/javascript," + encodeURIComponent(${JSON.stringify(base)}), shortCircuit: true };
      }
      return next(specifier, context);
    }`),
);
const { StatusStore } = await import("../src/store.js");

const DAY0 = Date.parse("2026-12-04T00:00:00Z");
const at = (hhmm) => DAY0 + (Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3))) * MINUTE;

function results(t, down) {
  const ok = !down(t);
  return [
    ["api", ok ? { ok, latencyMs: 40 } : { ok, latencyMs: 8000, error: "HTTP 502" }],
    ["relay", { ok: true, latencyMs: 60 }],
  ];
}

// One cron run per minute over [from, to), applied to one state.
function simulate(from, to, down = () => false, state = emptyState()) {
  for (let t = from; t < to; t += MINUTE) applyRun(state, results(t, down), t + 1234, 90);
  return state;
}

const fullDay = (fn) => simulate(DAY0, DAY0 + 86400000, fn);

test("a steady day is 1,440 up minutes", () => {
  const state = fullDay();
  for (const id of ["api", "relay"]) {
    assert.deepEqual(state.checks[id].days["2026-12-04"], [1440, 1440, (id === "api" ? 40 : 60) * 1440, 1440]);
    assert.deepEqual(state.checks[id].incidents, []);
  }
});

test("a 1-minute outage at 19:17 is exactly 1 down minute", () => {
  const state = fullDay((t) => t === at("19:17"));
  assert.deepEqual(state.checks.api.days["2026-12-04"].slice(0, 2), [1439, 1440]);
  assert.deepEqual(state.checks.api.incidents, [{ start: at("19:17"), end: at("19:18"), error: "HTTP 502" }]);
  assert.deepEqual(state.checks.relay.days["2026-12-04"].slice(0, 2), [1440, 1440]);
});

test("an outage over midnight splits between the two days", () => {
  const state = simulate(at("23:00"), DAY0 + 86400000 + 60 * MINUTE, (t) =>
    t >= at("23:58") && t < DAY0 + 86400000 + 3 * MINUTE,
  );
  const days = state.checks.api.days;
  assert.deepEqual(days["2026-12-04"].slice(0, 2), [58, 60]);
  assert.deepEqual(days["2026-12-05"].slice(0, 2), [57, 60]);
  assert.equal(state.checks.api.incidents.length, 1);
});

test("flapping counts every down minute as down", () => {
  const state = fullDay((t) => (t / MINUTE) % 2 === 1);
  assert.deepEqual(state.checks.api.days["2026-12-04"].slice(0, 2), [720, 1440]);
  // 720 outages, kept to the newest 50.
  assert.equal(state.checks.api.incidents.length, 50);
});

test("a repeated run for the same minute is not counted twice", () => {
  const state = simulate(at("10:00"), at("10:01"));
  const again = applyRun(state, results(at("10:00"), () => false), at("10:00") + 30000, 90);
  assert.equal(again.recorded, false);
  assert.deepEqual(state.checks.api.days["2026-12-04"].slice(0, 2), [1, 1]);
});

test("missed cron minutes are a gap, not up time", () => {
  const state = simulate(at("10:00"), at("10:01"));
  applyRun(state, results(at("12:00"), () => false), at("12:00"), 90);
  assert.deepEqual(state.checks.api.days["2026-12-04"].slice(0, 2), [2, 2]);
});

test("the KV version 1 history converts from checks to minutes", () => {
  const old = { version: 1, checks: { api: { last: null, days: { "2026-12-04": [200, 228, 8000] } } } };
  const state = seedFrom(old);
  assert.deepEqual(state.checks.api.days["2026-12-04"], [1000, 1140, 8000, 200]);
  assert.deepEqual(state.checks.api.incidents, []);
});

// Durable Object storage: persists across instances, like the real one
// after eviction. Values are cloned, as structured clone does.
function fakeStorage() {
  const map = new Map();
  let writes = 0;
  return {
    async get(k) {
      return map.has(k) ? structuredClone(map.get(k)) : undefined;
    },
    async put(k, v) {
      writes += 1;
      map.set(k, structuredClone(v));
    },
    get writes() {
      return writes;
    },
  };
}

test("a 1-minute outage survives consecutive runs through the Durable Object", async () => {
  const storage = fakeStorage();
  const kv = {
    async get() {
      return { version: 1, checks: { api: { last: null, days: { "2026-12-03": [288, 288, 11520] } } } };
    },
  };
  const down = (t) => t === at("19:17");
  // A fresh instance every minute, so nothing is carried in memory: each
  // run has to read what the previous run wrote.
  for (let t = at("19:15"); t <= at("19:20"); t += MINUTE) {
    const store = new StatusStore({ storage }, { STATUS: kv });
    await store.record(results(t, down), t + 500);
  }
  const state = await new StatusStore({ storage }, { STATUS: kv }).snapshot();
  const api = state.checks.api;
  assert.deepEqual(api.incidents, [{ start: at("19:17"), end: at("19:18"), error: "HTTP 502" }]);
  assert.deepEqual(api.days["2026-12-04"].slice(0, 2), [5, 6]);
  // The KV history was carried over once.
  assert.deepEqual(api.days["2026-12-03"].slice(0, 2), [1440, 1440]);
  // One seed write, then one write per minute.
  assert.equal(storage.writes, 1 + 6);
});
