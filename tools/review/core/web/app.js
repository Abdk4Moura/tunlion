"use strict";
// The page renders what the server decided: statuses, approvals, the gate, where a pin sits.
const $ = (s) => document.querySelector(s);
const S = { builds: [], view: null, comments: [], filter: "all", mode: "side", sel: null, me: null };
const KINDS = ["all", "changed", "new", "removed", "missing", "unapproved"];
const stored = (k, v) => { try { return v === undefined ? localStorage.getItem(k) : localStorage.setItem(k, v); } catch { return null; } };

// Everything shown is set as text, never as markup: comments come from anyone on the network.
function el(tag, props = {}, ...kids) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids.filter((k) => k !== null && k !== false && k !== undefined));
  return node;
}
function toast(text) {
  const t = $("#toast"); t.textContent = text; t.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.hidden = true; }, 4000);
}
async function api(method, url, body) {
  const headers = { "Content-Type": "application/json" };
  if (stored("token")) headers.Authorization = "Bearer " + stored("token");
  if (body && !stored("token")) body = { ...body, author: stored("name") || "" };
  const r = await fetch(url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({ error: r.statusText }));
  if (!r.ok) { toast(data.error); throw new Error(data.error); }
  return data;
}

async function signIn() {
  const given = prompt("Your token, or just your name (no token):", stored("name") || "");
  if (given === null) return;
  stored("token", ""); stored("name", "");
  if (given.length >= 16) stored("token", given.trim()); else stored("name", given.trim());
  await whoAmI();
}
async function whoAmI() {
  S.me = (stored("token") || stored("name")) ? await api("POST", "/api/whoami", {}).catch(() => null) : null;
  $("#who").textContent = S.me ? `You: ${S.me.name}${S.me.owner ? " (owner)" : ""}` : "Sign in";
}

const ids = () => {
  const out = new Map();
  for (const r of S.view.screens) {
    if (!out.has(r.id)) out.set(r.id, []);
    out.get(r.id).push(r);
  }
  return out;
};
const matches = (rows) => S.filter === "all" || rows.some((r) => S.filter === "unapproved" ? r.approved === false : r.status === S.filter);
const rowFor = () => {
  const rows = ids().get(S.sel) || [];
  return rows.find((r) => r.theme === $("#theme").value) || rows[0];
};
const openOn = (id) => S.comments.filter((c) => c.screen === id && !c.resolved).length;

function renderList() {
  const find = $("#find").value.toLowerCase(), client = $("#client").value;
  const list = $("#list"); list.replaceChildren();
  for (const [id, rows] of ids()) {
    if (!matches(rows) || (client && rows[0].client !== client) || !id.toLowerCase().includes(find)) continue;
    const tags = [...new Set(rows.map((r) => r.status))].filter((s) => s !== "unchanged")
      .map((s) => el("span", { className: "tag " + s, textContent: s }));
    if (rows.some((r) => r.approved === false)) tags.push(el("span", { className: "tag todo", textContent: "not approved" }));
    if (openOn(id)) tags.push(el("span", { className: "tag", textContent: openOn(id) + " open" }));
    list.append(el("button", { className: "row" + (id === S.sel ? " on" : ""), onclick: () => select(id) },
      el("div", {}, id), ...tags, el("small", { textContent: rows[0].owner || "" })));
  }
  if (!list.children.length) list.append(el("p", { className: "dim", textContent: "Nothing matches." }));
}

function select(id) { S.sel = id; location.hash = `${S.view.id}/${id}`; renderList(); renderScreen(); renderComments(); }

function shot(url, size, caption, pins, overlay) {
  const box = el("div", { className: "shot" + (S.mode === "difference" && overlay ? " blend" : "") },
    el("img", { src: url, alt: caption, draggable: false }));
  if (overlay) {
    const top = el("img", { src: overlay.url, className: "over", alt: "", draggable: false });
    top.style.opacity = overlay.opacity;
    box.append(top);
  }
  const pct = (v, of) => (100 * v / of) + "%";
  for (const c of pins || []) {
    if (c.at.orphan) continue;
    if (c.at.rect) {
      const r = el("div", { className: "box" });
      Object.assign(r.style, { left: pct(c.at.rect[0], size[0]), top: pct(c.at.rect[1], size[1]), width: pct(c.at.rect[2], size[0]), height: pct(c.at.rect[3], size[1]) });
      box.append(r);
    }
    const pin = el("div", { className: "pin" + (c.at.stale ? " stale" : ""), textContent: c.n, title: c.text });
    Object.assign(pin.style, { left: pct(c.at.x, size[0]), top: pct(c.at.y, size[1]) });
    box.append(pin);
  }
  if (pins) {
    // A click drops a pin; a drag boxes a region.
    let from = null;
    box.onpointerdown = (ev) => { from = [ev.clientX, ev.clientY]; };
    box.onpointerup = (ev) => { if (from) newComment(from, [ev.clientX, ev.clientY], box, size); from = null; };
  }
  return el("figure", {}, el("figcaption", { textContent: caption }), box);
}

async function newComment(from, to, box, size) {
  const r = box.getBoundingClientRect(), row = rowFor();
  const inCapture = ([cx, cy]) => [
    Math.round(Math.min(1, Math.max(0, (cx - r.left) / r.width)) * size[0]),
    Math.round(Math.min(1, Math.max(0, (cy - r.top) / r.height)) * size[1])];
  const [x, y] = inCapture(from), [x2, y2] = inCapture(to);
  const dragged = Math.hypot(to[0] - from[0], to[1] - from[1]) > 8;
  const rect = dragged ? [Math.min(x, x2), Math.min(y, y2), Math.abs(x2 - x), Math.abs(y2 - y)] : null;
  if (!S.me) await signIn();
  const text = S.me && prompt("Comment on this spot:");
  if (!text) return;
  await api("POST", "/api/comments", { build: S.view.id, screen: row.id, theme: row.theme, x, y, rect, text });
  await loadComments(); renderList(); renderScreen(); renderComments();
}

async function approve(row, revoke) {
  if (!S.me) await signIn();
  if (!S.me) return;
  const done = await api(revoke ? "DELETE" : "POST", `/api/builds/${S.view.id}/approvals`, { screen: row.id });
  if (!done.counts && !revoke) toast("Recorded, but only an approver's approval passes the release check.");
  await loadBuild(S.view.id, false);
}

function renderScreen() {
  const head = $("#head"), modes = $("#modes"), stage = $("#stage");
  head.replaceChildren(); modes.replaceChildren(); stage.replaceChildren();
  const row = S.sel && rowFor();
  if (!row) { head.append(el("span", { className: "dim", textContent: "Pick a screen." })); return; }
  head.append(el("b", { textContent: row.id }), el("span", { className: "tag " + row.status, textContent: row.status }),
    el("span", { className: "dim", textContent: [row.theme, row.state, row.owner, row.source].filter(Boolean).join(" · ") }));
  if (row.approved === false) head.append(el("button", { textContent: "Approve screen", onclick: () => approve(row) }));
  if (row.approved === true) head.append(el("span", { className: "ok", textContent: "approved" }),
    el("button", { textContent: "Revoke", onclick: () => approve(row, true) }));
  const pins = S.comments.filter((c) => c.screen === row.id && c.theme === row.theme && ($("#resolved").checked || !c.resolved));
  const both = row.url && row.before;
  if (both) for (const [mode, label] of [["side", "Side by side"], ["fade", "Onion skin"], ["difference", "Difference"], ["marked", "Changed pixels"]]) {
    if (mode === "marked" && !row.diff?.url) continue;
    modes.append(el("button", { textContent: label, className: S.mode === mode ? "on" : "", onclick: () => { S.mode = mode; renderScreen(); } }));
  }
  if (row.diff?.pixels) modes.append(el("span", { className: "dim", textContent: `${row.diff.pixels} pixels differ` }));
  if (!row.url) {
    stage.append(el("p", { className: "bad", textContent: row.status === "removed" ? "Removed: this build no longer declares the screen." : "Missing: declared, but this build has no capture of it." }));
    if (row.before) stage.append(shot(row.before.url, row.before.size, "previous build", null));
    return;
  }
  const mode = both && (row.diff?.url || S.mode !== "marked") ? S.mode : "side";
  if (mode === "side") {
    if (both) stage.append(shot(row.before.url, row.before.size, "previous build", null));
    stage.append(shot(row.url, row.size, "this build: click to comment", pins));
  } else if (mode === "marked") {
    stage.append(shot(row.diff.url, row.size, "changed pixels: click to comment", pins));
  } else {
    const overlay = { url: row.before.url, opacity: mode === "fade" ? 0.5 : 1 };
    stage.append(shot(row.url, row.size, mode === "fade" ? "both builds, half each" : "black where nothing changed", pins, overlay));
  }
}

async function act(method, url, body) {
  await api(method, url, body || {});
  await loadComments(); renderList(); renderScreen(); renderComments();
}
function card(c) {
  const who = (x) => x.author + (x.owner ? " (owner)" : "");
  const base = `/api/comments/${c.id}`;
  const ask = (label, was) => S.me ? prompt(label, was || "") : (toast("Sign in first."), null);
  const node = el("div", { className: "card" + (c.resolved ? " done" : "") },
    el("div", {}, el("b", { textContent: `#${c.n} ${who(c)}` }), el("span", { className: "dim", textContent: ` ${c.time.slice(0, 16)}` })),
    el("button", { className: "dim", textContent: `${c.screen} (${c.theme}) for ${c.ownerTag}`, onclick: () => { if (ids().has(c.screen)) { $("#theme").value = c.theme; select(c.screen); } } }),
    el("p", { textContent: c.text }),
    c.at.note && el("p", { className: "bad", textContent: c.at.note }),
    c.crop && el("a", { href: "/" + c.crop, target: "_blank", textContent: "crop" }));
  for (const r of c.replies) node.append(el("p", { textContent: `↳ ${who(r)}: ${r.text}` }));
  node.append(el("div", {},
    el("button", { textContent: "Reply", onclick: () => { const t = ask("Reply:"); if (t) act("POST", base + "/replies", { text: t }); } }),
    el("button", { textContent: c.resolved ? "Reopen" : "Resolve", onclick: () => S.me ? act("PATCH", base, { resolved: !c.resolved }) : toast("Sign in first.") }),
    el("button", { textContent: "Edit", onclick: () => { const t = ask("Comment:", c.text); if (t) act("PATCH", base, { text: t }); } }),
    el("button", { textContent: "Delete", onclick: () => { if (confirm("Delete this comment?")) act("DELETE", base); } })));
  return node;
}
function renderComments() {
  const box = $("#comments"); box.replaceChildren();
  const show = S.comments.filter((c) => $("#resolved").checked || !c.resolved);
  const here = show.filter((c) => c.screen === S.sel), rest = show.filter((c) => c.screen !== S.sel);
  box.append(el("h4", { textContent: `This screen (${here.length})` }), ...here.map(card),
    el("h4", { textContent: `Elsewhere (${rest.length})` }), ...rest.map(card));
}

async function loadComments() {
  const db = await api("GET", `/api/comments?build=${S.view.id}`);
  S.comments = db.comments; S.seq = db.seq;
}
function renderChrome() {
  const v = S.view, n = v.counts;
  const gate = $("#gate");
  gate.textContent = `${n.unapproved} changed screens not approved, ${n.missing} missing`;
  gate.className = "chip " + (S.gate.ok ? "ok" : "bad");
  $("#absent").hidden = !v.absent.length;
  $("#absent").textContent = `No captures at all in this build from: ${v.absent.join(", ")}`;
  const fill = (sel, values, label) => {
    const was = sel.value;
    sel.replaceChildren(...values.map((x) => el("option", { value: x, textContent: label(x) })));
    if (values.includes(was)) sel.value = was;
  };
  fill($("#client"), ["", ...new Set(v.screens.map((r) => r.client))], (x) => x || "all");
  fill($("#theme"), [...new Set(v.screens.map((r) => r.theme).filter(Boolean))].sort().reverse(), (x) => x);
  $("#filters").replaceChildren(...KINDS.map((k) => el("button", {
    textContent: k === "all" ? `all ${n.screens}` : `${k} ${n[k]}`, className: S.filter === k ? "on" : "",
    onclick: () => { S.filter = k; renderChrome(); renderList(); },
  })));
}
async function loadBuild(id, reset = true) {
  S.view = await api("GET", `/api/builds/${id}`);
  S.gate = await api("GET", `/api/builds/${id}/check`);
  $("#build").value = S.view.id;
  if (reset && !ids().has(S.sel)) S.sel = null;
  await loadComments(); renderChrome(); renderList(); renderScreen(); renderComments();
}

async function main() {
  S.builds = await api("GET", "/api/builds");
  // A sign-in link carries the token after #key=, which the browser never sends in a request line.
  const key = location.hash.match(/^#key=(.+)$/);
  if (key) { stored("token", key[1]); history.replaceState(null, "", location.pathname); }
  await whoAmI();
  $("#who").onclick = signIn;
  if (!S.builds.length) { $("#head").textContent = "No build has been ingested yet."; return; }
  $("#build").replaceChildren(...S.builds.map((b) => el("option", { value: b.id, textContent: `${b.id} ${b.branch} ${b.time.slice(0, 16)}` })));
  $("#build").onchange = () => loadBuild($("#build").value);
  $("#client").onchange = $("#find").oninput = renderList;
  $("#theme").onchange = $("#resolved").onchange = () => { renderScreen(); renderComments(); };
  const [build, ...rest] = location.hash.slice(1).split("/");
  S.sel = rest.join("/") || null;
  await loadBuild(S.builds.some((b) => b.id === build) ? build : S.builds[0].id);
  setInterval(async () => {
    const news = await api("GET", `/api/new?since=${S.seq}`).catch(() => null);
    if (news && news.seq !== S.seq) { await loadComments(); renderList(); renderScreen(); renderComments(); }
  }, 8000);
}
main();
