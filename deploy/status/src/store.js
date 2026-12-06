// The status page's state lives in one SQLite-backed Durable Object instance
// ("status"). Durable Object storage is strongly consistent and a single
// instance handles one call at a time, so every minute's read-modify-write
// sees the previous minute's write. That is what makes a one-minute outage
// impossible to lose, which eventually consistent KV could not promise.
//
// Storage is one key, "state", through the key-value API (a hidden SQLite
// table on this backend): one row read and one row written per minute.

import { DurableObject } from "cloudflare:workers";
import { applyRun, seedFrom } from "./ledger.js";

const STATE_KEY = "state";
const HISTORY_DAYS = 90;

export class StatusStore extends DurableObject {
  // Called by the cron once a minute with that minute's probe results.
  async record(results, now) {
    const state = await this.load();
    const run = applyRun(state, results, now, HISTORY_DAYS);
    if (run.recorded) await this.ctx.storage.put(STATE_KEY, state);
    return run;
  }

  // Called by the page and /api/status.
  async snapshot() {
    return this.load();
  }

  async load() {
    const state = await this.ctx.storage.get(STATE_KEY);
    if (state) return state;
    // First use: carry over the 90-day history from the old KV record once.
    const old = this.env.STATUS ? await this.env.STATUS.get(STATE_KEY, "json") : null;
    const seeded = seedFrom(old);
    await this.ctx.storage.put(STATE_KEY, seeded);
    return seeded;
  }
}
