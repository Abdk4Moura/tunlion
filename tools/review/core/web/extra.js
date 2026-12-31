"use strict";
// Focus (F): one screen's neighbourhood across phone states. Diff (D): a build against another.
// Uses app.js's globals (S, G, $, $$, esc, stateGraph, indexState, screenTitle, jump, ...).

const REAL = new Set(["nav", "overlay", "close", "inplace"]);
const F = { hops: 1, states: null, theme: null, search: "" };
const allIdx = () => {
  if (!S._idx || S._idxFor !== S.data) {
    S._idx = {}; S._idxFor = S.data;
    S.data.states.forEach(g => {
      const ix = indexState(g); ix.inc = {};
      g.edges.forEach(e => { if (REAL.has(e.kind) && e.to && e.to !== e.from) (ix.inc[e.to] = ix.inc[e.to] || []).push(e); });
      ix.pk = {}; g.screens.forEach(s => { ix.pk[s.twin] = s; });
      S._idx[g.state] = ix;
    });
  }
  return S._idx;
};
function tapLabel(e) {
  if (!e) return "";
  const k = String(e.label || "").replace(/\s+/g, " ").trim();
  return e.value !== undefined ? `type "${String(e.value).slice(0, 24)}" into ${k.slice(0, 24)}` : k.slice(0, 48);
}
function reachableFromHome(ix) {
  const start = ix.screens.find(s => s.start === "home") || ix.starts[0];
  const seen = new Set([start.id]); const q = [start.id];
  while (q.length) { const id = q.shift(); (ix.out[id] || []).forEach(e => { if (REAL.has(e.kind) && e.to && !seen.has(e.to)) { seen.add(e.to); q.push(e.to); } }); }
  return seen;
}
function deadEnds(ix) {
  return ix.screens.filter(s => !(ix.out[s.id] || []).some(e => REAL.has(e.kind) && e.to && e.to !== s.id));
}

// ---------- focus ----------
function openFocus(id = S.screen) {
  F.states = F.states || new Set(S.data.states.map(g => g.state));
  F.theme = S.theme;
  S.focus = id; S.tab = "screen";
  $("#focus").hidden = false;
  renderFocus(); renderTabs(); renderList();
}
function closeFocus() { S.focus = null; $("#focus").hidden = true; renderList(); }
async function refocus(state, id) {
  if (state !== S.state || id !== S.screen) await jump(id, 0, S.theme, state);
  S.focus = id; renderFocus(); renderList();
}
const COL_CAP = 10;
function card(state, s, label, cls = "", states = null) {
  const n = S.comments.filter(c => !c.resolved && !(c.at && c.at.orphan) && c.screen === s.id).length;
  const where = states && states.length > 1
    ? `${esc(stateGraph(state).label)} +${states.length - 1} more state${states.length > 2 ? "s" : ""}`
    : esc(stateGraph(state).label);
  return `<div class="fcard ${cls}" data-state="${esc(state)}" data-id="${esc(s.id)}" tabindex="0"${states ? ` title="${esc(states.map(st => stateGraph(st).label).join(", "))}"` : ""}>
    <div class="fimg"><img src="${esc(thumbOf(s, F.theme))}" alt="" decoding="async" width="64" height="142">${n ? `<span class="badge">${n}</span>` : ""}</div>
    <div class="fcap"><b>${esc(screenTitle(s))}</b><small>${esc(s.short)} · ${where}</small>${label ? `<span class="tap">${esc(label)}</span>` : ""}</div></div>`;
}
function renderFocus() {
  if (!S.focus) return;
  const idx = allIdx(); const me = G.byId[S.screen];
  if (!me) { $("#focus-graph").innerHTML = `<div class="fnone">This screen is not in the build shown.</div>`; return; }
  const key = me.twin;
  const states = S.data.states.map(g => g.state).filter(st => F.states.has(st) && idx[st]);
  // The same screen in each phone state (by the taps that reach it).
  const same = []; states.forEach(st => { const s = st === S.state ? me : idx[st].pk[key]; if (s) same.push([st, s]); });
  // One card per screen: the same screen reached in several phone states is one card listing them.
  const inc1 = new Map(), inc2 = new Map(), out1 = new Map(), out2 = new Map();
  const ident = (s) => s.twin;
  const add = (m, st, s, label) => {
    const k = ident(s); const v = m.get(k);
    if (!v) { m.set(k, { st, s, labels: [label], states: [st] }); return; }
    if (!v.labels.includes(label)) v.labels.push(label);
    if (!v.states.includes(st)) { v.states.push(st); if (st === S.state) { v.st = st; v.s = s; } }
  };
  same.forEach(([st, s]) => {
    (idx[st].inc[s.id] || []).forEach(e => { const from = idx[st].byId[e.from]; if (from) add(inc1, st, from, tapLabel(e)); });
    (idx[st].out[s.id] || []).forEach(e => { if (REAL.has(e.kind) && e.to && e.to !== s.id && idx[st].byId[e.to]) add(out1, st, idx[st].byId[e.to], tapLabel(e)); });
  });
  if (F.hops > 1) {
    const meKey = ident(me);
    inc1.forEach(v => v.states.forEach(st => { const s = st === v.st ? v.s : idx[st].pk[ident(v.s)]; if (!s) return;
      (idx[st].inc[s.id] || []).forEach(e => { const from = idx[st].byId[e.from]; if (from && !inc1.has(ident(from)) && ident(from) !== meKey) add(inc2, st, from, tapLabel(e)); }); }));
    out1.forEach(v => v.states.forEach(st => { const s = st === v.st ? v.s : idx[st].pk[ident(v.s)]; if (!s) return;
      (idx[st].out[s.id] || []).forEach(e => { const to = idx[st].byId[e.to]; if (REAL.has(e.kind) && to && !out1.has(ident(to)) && ident(to) !== meKey) add(out2, st, to, tapLabel(e)); }); }));
  }
  F.open = F.open || {};
  const col = (title, m, cls) => {
    const all = [...m.values()]; const shown = F.open[cls] ? all : all.slice(0, COL_CAP);
    return `<div class="fcol ${cls}"><div class="fhead">${title} <span class="count">${m.size}</span></div>` +
      (shown.map(v => card(v.st, v.s, v.labels.slice(0, 2).join(", ") + (v.labels.length > 2 ? ` +${v.labels.length - 2}` : ""), "", v.states)).join("") || `<div class="fnone">None</div>`) +
      (all.length > shown.length ? `<button class="ghost fmore" data-col="${cls}">Show ${all.length - shown.length} more</button>` : "") + `</div>`;
  };
  const cols = (F.hops > 1 ? col("2 taps before", inc2, "in2") : "") + col("Leads here", inc1, "in1") +
    `<div class="fcol center"><div class="fhead">This screen</div>${card(S.state, me, "", "me")}
      <div class="fsame">${same.length} of ${states.length} ${S.data.phone ? "phone states" : "states"} have it${same.length < states.length ? ": not in " + esc(states.filter(st => !same.some(x => x[0] === st)).map(st => stateGraph(st).label).join(", ")) : ""}</div></div>` +
    col("Leads to", out1, "out1") + (F.hops > 1 ? col("2 taps after", out2, "out2") : "");
  const graph = $("#focus-graph");
  graph.innerHTML = cols + `<svg class="flines"></svg>`;
  // A new focus starts at the top: a scroll position left from the last graph would hide this one.
  graph.scrollTop = 0; graph.scrollLeft = 0;
  $("#focus-title").textContent = `${screenTitle(me)} (${me.short})`;
  $$("#focus-hops button").forEach(b => b.classList.toggle("on", +b.dataset.h === F.hops));
  $$("#focus-theme button").forEach(b => b.classList.toggle("on", b.dataset.t === F.theme));
  $("#focus-states").innerHTML = S.data.states.map(g => `<button data-st="${esc(g.state)}" class="${F.states.has(g.state) ? "on" : ""}">${esc(g.label)}</button>`).join("");
  // Lists for the current phone state.
  const ix = idx[S.state]; const reach = reachableFromHome(ix);
  const unreachable = ix.screens.filter(s => !reach.has(s.id)); const dead = deadEnds(ix);
  const chip = s => `<button class="chipbtn" data-state="${esc(S.state)}" data-id="${esc(s.id)}">${esc(screenTitle(s))} <small>${esc(s.short)}</small></button>`;
  $("#focus-lists").innerHTML = `<div><div class="fhead">Unreachable from Home in ${esc(stateGraph(S.state).label)} <span class="count">${unreachable.length}</span></div>
      <p class="fnote">Only reached from another entry (after a join, an invitation) or not by tapping.</p>${unreachable.map(chip).join("") || '<div class="fnone">None</div>'}</div>
    <div><div class="fhead">Dead ends <span class="count">${dead.length}</span></div><p class="fnote">No tap here opens or changes anything (Back aside).</p>${dead.map(chip).join("") || '<div class="fnone">None</div>'}</div>`;
  $$("#focus .fcard, #focus .chipbtn").forEach(el => {
    el.addEventListener("click", () => refocus(el.dataset.state, el.dataset.id));
    el.addEventListener("keydown", e => { if (e.key === "Enter") { e.stopPropagation(); refocus(el.dataset.state, el.dataset.id); } });
  });
  $$("#focus .fmore").forEach(b => b.addEventListener("click", () => { F.open[b.dataset.col] = true; renderFocus(); }));
  requestAnimationFrame(drawFocusLines);
}
function drawFocusLines() {
  const g = $("#focus-graph"); const svg = g.querySelector("svg.flines"); if (!svg) return;
  const gr = g.getBoundingClientRect();
  svg.setAttribute("width", 1); svg.setAttribute("height", 1); // measure the content, not the last drawing
  svg.setAttribute("width", g.scrollWidth); svg.setAttribute("height", g.scrollHeight);
  const me = g.querySelector(".fcard.me .fimg"); if (!me) return;
  const m = me.getBoundingClientRect(); const mx = m.left - gr.left + g.scrollLeft, my = m.top - gr.top + g.scrollTop + m.height / 2;
  let d = "";
  const line = (a, b, left) => { const c = (a[0] + b[0]) / 2; d += `M${a[0]},${a[1]} C${c},${a[1]} ${c},${b[1]} ${b[0]},${b[1]} `; };
  const pos = (el, side) => { const r = el.querySelector(".fimg").getBoundingClientRect(); return [(side === "r" ? r.right : r.left) - gr.left + g.scrollLeft, r.top - gr.top + g.scrollTop + r.height / 2]; };
  const mr = [mx + m.width, my], ml = [mx, my];
  $$(".fcol.in1 .fcard", g).forEach(el => line(pos(el, "r"), ml));
  $$(".fcol.out1 .fcard", g).forEach(el => line(mr, pos(el, "l")));
  const firstOf = sel => g.querySelector(sel);
  if (F.hops > 1) {
    const i1 = firstOf(".fcol.in1"), o1 = firstOf(".fcol.out1");
    if (i1) { const r = i1.getBoundingClientRect(); const x = r.left - gr.left + g.scrollLeft; $$(".fcol.in2 .fcard", g).forEach(el => line(pos(el, "r"), [x, pos(el, "r")[1]])); }
    if (o1) { const r = o1.getBoundingClientRect(); const x = r.right - gr.left + g.scrollLeft; $$(".fcol.out2 .fcard", g).forEach(el => line([x, pos(el, "l")[1]], pos(el, "l"))); }
  }
  svg.innerHTML = `<path d="${d}"/>`;
}
function searchScreens(q) {
  q = q.trim().toLowerCase(); if (!q) return [];
  const out = [];
  S.data.states.forEach(g => { if (g.state !== S.state && !F.allStatesSearch) return;
    g.screens.forEach(s => {
      const text = [screenTitle(s), s.id, s.route].concat((s.frames[0].nodes || []).map(n => n.text || n.desc || "")).join(" ").toLowerCase();
      const title = (screenTitle(s) + " " + s.id).toLowerCase();
      const score = title.startsWith(q) ? 0 : title.includes(q) ? 1 : s.route.toLowerCase().includes(q) ? 2 : text.includes(q) ? 3 : 9;
      if (score < 9) out.push([score, g.state, s]);
    }); });
  return out.sort((a, b) => a[0] - b[0]).slice(0, 14).map(x => [x[1], x[2]]);
}
function renderSearch() {
  const res = searchScreens($("#focus-search").value);
  const box = $("#focus-results");
  box.hidden = !res.length;
  box.innerHTML = res.map(([st, s], i) => `<button data-state="${esc(st)}" data-id="${esc(s.id)}" class="${i === 0 ? "on" : ""}">${esc(screenTitle(s))} <small>${esc(s.short)}</small></button>`).join("");
  $$("button", box).forEach(b => b.addEventListener("mousedown", e => { e.preventDefault(); pickSearch(b); }));
}
function pickSearch(b) { if (!b) return; $("#focus-results").hidden = true; $("#focus-search").value = ""; $("#focus-search").blur(); refocus(b.dataset.state, b.dataset.id); }

// ---------- diff ----------
const D = { base: null, view: null, filter: "changed", sel: null, theme: null };
async function openDiff() {
  if (S.builds.length < 2) return toast("Only one build is published so far, so there is nothing to compare.");
  D.theme = D.theme || S.theme;
  const others = S.builds.filter(b => b.id !== S.build);
  if (!D.base || D.base === S.build) D.base = (S.builds[S.builds.findIndex(b => b.id === S.build) + 1] || others[0]).id;
  $("#diff").hidden = false;
  $("#diff-base").innerHTML = others.map(b => `<option value="${esc(b.id)}">${esc(buildWords(b))}</option>`).join("");
  $("#diff-base").value = D.base;
  $("#diff-head").textContent = buildWords(curBuild());
  await loadBase(); renderDiff();
}
function closeDiff() { $("#diff").hidden = true; }
async function loadBase() {
  D.view = await api("GET", `/api/builds/${S.build}?base=${D.base}`);
}
const KINDS = { changed: "Changed", new: "New", removed: "Removed", missing: "Missing", unapproved: "Not approved", unchanged: "Same" };
function diffRows() {
  const byId = new Map();
  D.view.screens.filter(r => r.client === S.client).forEach(r => {
    if (!byId.has(r.id) || r.theme === D.theme) byId.set(r.id, r);
  });
  const rows = [...byId.values()];
  const unapproved = new Set(D.view.screens.filter(r => r.approved === false).map(r => r.id));
  return rows.map(r => ({ ...r, unapproved: unapproved.has(r.id) }));
}
function renderDiff() {
  const rows = diffRows();
  const of = k => rows.filter(r => k === "unapproved" ? r.unapproved : r.status === k);
  $("#diff-counts").innerHTML = Object.keys(KINDS).map(k =>
    `<button data-k="${k}" class="${D.filter === k ? "on" : ""}">${KINDS[k]} <span class="count">${of(k).length}</span></button>`).join("");
  $$("#diff-counts button").forEach(b => b.addEventListener("click", () => { D.filter = b.dataset.k; D.sel = null; renderDiff(); }));
  $$("#diff-theme button").forEach(b => b.classList.toggle("on", b.dataset.t === D.theme));
  const shown = of(D.filter).sort((a, b) => (a.state || "").localeCompare(b.state || "") || a.id.localeCompare(b.id));
  let last = null, html = "";
  shown.forEach((r, i) => {
    if (r.state !== last) { html += `<div class="grp">${esc(r.stateLabel || r.state || S.client)}</div>`; last = r.state; }
    const src = r.url || (r.before && r.before.url);
    html += `<button class="drow" data-i="${i}">${src ? `<img src="${esc(src)}" alt="" loading="lazy">` : "<span></span>"}
      <span><b>${esc(r.title || r.id)}</b><small>${esc(r.id)}</small></span></button>`;
  });
  $("#diff-list").innerHTML = html || `<div class="fnone">No ${KINDS[D.filter].toLowerCase()} screens.</div>`;
  $$("#diff-list .drow").forEach(b => b.addEventListener("click", () => { D.sel = shown[+b.dataset.i]; $$("#diff-list .drow").forEach(x => x.classList.toggle("on", x === b)); showDiffRow(D.sel); }));
  const first = $("#diff-list .drow"); if (first) first.click(); else $("#diff-view").innerHTML = "";
}
function img(src) { return new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = src; }); }
async function showDiffRow(r) {
  const pane = (title, url) => `<div class="dpane"><div class="fhead">${title}</div>${url ? `<img src="${esc(url)}" alt="">` : '<div class="fnone">Not in this build</div>'}</div>`;
  const before = r.before ? r.before.url : null, after = r.url || null;
  $("#diff-view").innerHTML = pane("Before: " + esc(r.before ? r.before.build : D.base), before) + pane("After: " + esc(BUILD), after) +
    `<div class="dpane"><div class="fhead">Difference <span class="count" id="diff-pct"></span></div><canvas id="diff-canvas"></canvas>
      ${after ? `<button class="ghost" id="diff-open">Open this screen</button>` : ""}
      ${r.approved === false ? `<button class="primary" id="diff-approve">Approve ${esc(r.theme)}</button>`
        : r.unapproved ? `<p>Another theme of this screen is not approved: switch the theme to see it.</p>` : ""}</div>`;
  if (after) $("#diff-open").addEventListener("click", () => { closeDiff(); jumpAnywhere(r.id); });
  if (r.approved === false) $("#diff-approve").addEventListener("click", () => approve(r.id, r.theme));
  const cv = $("#diff-canvas");
  if (!before || !after) { cv.remove(); $("#diff-pct").textContent = r.status; return; }
  const [A, B] = await Promise.all([img(before), img(after)]);
  const w = Math.round(B.width / 2), h = Math.round(B.height / 2);
  cv.width = w; cv.height = h;
  const ctx = cv.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(A, 0, 0, w, h); const a = ctx.getImageData(0, 0, w, h);
  ctx.drawImage(B, 0, 0, w, h); const b = ctx.getImageData(0, 0, w, h);
  const o = ctx.createImageData(w, h); let n = 0;
  for (let i = 0; i < a.data.length; i += 4) {
    const dd = Math.abs(a.data[i] - b.data[i]) + Math.abs(a.data[i + 1] - b.data[i + 1]) + Math.abs(a.data[i + 2] - b.data[i + 2]);
    const g = (b.data[i] + b.data[i + 1] + b.data[i + 2]) / 3;
    if (dd > 48) { n++; o.data[i] = 213; o.data[i + 1] = 92; o.data[i + 2] = 19; o.data[i + 3] = 255; }
    else { o.data[i] = o.data[i + 1] = o.data[i + 2] = 255 - (255 - g) * 0.35; o.data[i + 3] = 255; }
  }
  ctx.putImageData(o, 0, 0);
  $("#diff-pct").textContent = (n / (w * h) * 100).toFixed(1) + "% of pixels differ";
}

// ---------- keys and wiring ----------
window.extraKey = (e) => {
  const k = e.key;
  if (!$("#focus").hidden) {
    if (k === "Escape" || k === "f" || k === "F") { closeFocus(); return true; }
    if (k === "1" || k === "2") { F.hops = +k; renderFocus(); return true; }
    if (k === "/") { e.preventDefault(); $("#focus-search").focus(); return true; }
    if (k === "Enter") { closeFocus(); return true; }
    return false;
  }
  if (!$("#diff").hidden) {
    if (k === "Escape" || k === "d" || k === "D") { closeDiff(); return true; }
    if (k === "ArrowDown" || k === "ArrowUp") {
      e.preventDefault();
      const rows = $$("#diff-list .drow"); const i = rows.findIndex(r => r.classList.contains("on"));
      const n = rows[Math.max(0, Math.min(rows.length - 1, i + (k === "ArrowDown" ? 1 : -1)))]; if (n) { n.click(); n.scrollIntoView({ block: "nearest" }); }
      return true;
    }
    return true;
  }
  if (k === "f" || k === "F") { openFocus(); return true; }
  if (k === "d" || k === "D") { openDiff(); return true; }
  if (k === "/") { e.preventDefault(); openFocus(); $("#focus-search").focus(); return true; }
  if (k === "b" || k === "B") { $("#build-pick").focus(); return true; }
  return false;
};
document.addEventListener("DOMContentLoaded", () => {});
(function wire() {
  $("#t-focus").addEventListener("click", () => ($("#focus").hidden ? openFocus() : closeFocus()));
  $("#t-diff").addEventListener("click", openDiff);
  $("#focus-close").addEventListener("click", closeFocus);
  $("#focus-open").addEventListener("click", closeFocus);
  $$("#focus-hops button").forEach(b => b.addEventListener("click", () => { F.hops = +b.dataset.h; renderFocus(); }));
  $$("#focus-theme button").forEach(b => b.addEventListener("click", () => { F.theme = b.dataset.t; renderFocus(); }));
  $("#focus-states").addEventListener("click", e => {
    const b = e.target.closest("button"); if (!b) return;
    if (F.states.has(b.dataset.st) && F.states.size > 1) F.states.delete(b.dataset.st); else F.states.add(b.dataset.st);
    renderFocus();
  });
  const sIn = $("#focus-search");
  sIn.addEventListener("input", renderSearch);
  sIn.addEventListener("keydown", e => {
    e.stopPropagation();
    if (e.key === "Escape") { sIn.value = ""; $("#focus-results").hidden = true; sIn.blur(); }
    if (e.key === "Enter") pickSearch($("#focus-results button.on") || $("#focus-results button"));
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault(); const bs = $$("#focus-results button"); const i = bs.findIndex(b => b.classList.contains("on"));
      bs.forEach(b => b.classList.remove("on")); const n = bs[Math.max(0, Math.min(bs.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)))]; if (n) n.classList.add("on");
    }
  });
  $("#focus-allstates").addEventListener("change", e => { F.allStatesSearch = e.target.checked; renderSearch(); });
  $("#diff-close").addEventListener("click", closeDiff);
  $("#diff-base").addEventListener("change", async e => { D.base = e.target.value; e.target.blur(); await loadBase(); renderDiff(); });
  $$("#diff-theme button").forEach(b => b.addEventListener("click", () => { D.theme = b.dataset.t; renderDiff(); }));
  $("#build-pick").addEventListener("change", e => { switchBuild(e.target.value); e.target.blur(); });
  window.addEventListener("resize", () => { if (S.focus) drawFocusLines(); });
  $("#focus-graph").addEventListener("scroll", () => { if (S.focus && !F.lineFrame) F.lineFrame = requestAnimationFrame(() => { F.lineFrame = 0; drawFocusLines(); }); }, { passive: true });
})();
