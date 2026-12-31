"use strict";
window.__errs = []; window.addEventListener("error", e => { window.__errs.push(String(e.message || e.type) + " " + (e.filename || (e.target && e.target.src) || "") + ":" + (e.lineno || "")); }, true);
// Screen captures, the links between them, and comments on a spot. Grown from an app mockup:
// its layout, timings and behaviour are kept (see PARITY.md); the data is the review server's.

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
let BUILD = "";
let PRIMARY = [];

const S = {
  data: null, W: 1078, H: 2399, scale: 0.35,
  state: "owner", theme: "light", screen: null, frame: 0, history: [],
  hover: false, commenting: false, tab: "screen", showResolved: false,
  comments: [], seq: 0, busy: false, draft: null, mapZoom: 1, highlight: null,
  builds: [], build: null, base: "", view: null, client: null, gate: null, me: null, focus: null, hops: 1,
};
let G = null; // current state's graph: {screens, byId, edges, out}

// ---------- data ----------
function indexState(g) {
  const byId = {}; g.screens.forEach(s => byId[s.id] = s);
  const out = {};
  g.edges.forEach(e => { (out[e.from] = out[e.from] || []).push(e); });
  const starts = g.screens.filter(s => s.start);
  return { ...g, byId, out, starts };
}
function stateGraph(name) { return S.data.states.find(s => s.state === name); }
function cur() { return G.byId[S.screen]; }
function frames(screen, theme = S.theme) { return (theme === "dark" && screen.dark && screen.dark.length ? screen.dark : screen.frames); }
function frameNodes(screen, f) { const fr = screen.frames[Math.min(f, screen.frames.length - 1)]; return fr ? fr.nodes || [] : []; }
function frameImg(screen, f, theme = S.theme) { const fs = frames(screen, theme); return S.base + fs[Math.min(f, fs.length - 1)].img; }
function thumbOf(screen, theme = S.theme, base = S.base) { const f = frames(screen, theme)[0]; return base + (f.thumb || f.img); }
function nodeLabel(n) {
  if (!n) return "";
  const t = n.text || n.desc || n.tag || n.key || "";
  return String(t).replace(/\s+/g, " ").trim().slice(0, 90);
}
function screenTitle(s) { return s.title; }
function scroller(screen) { return screen && screen.scrollBox ? { b: screen.scrollBox } : null; }

// ---------- layout ----------
function layout() {
  const wrap = $("#phone-wrap");
  const size = G && cur() ? cur().size : [S.W, S.H];
  [S.W, S.H] = size;
  const availH = wrap.clientHeight - 8, availW = wrap.clientWidth - 8;
  let h = Math.min(availH - 22, 900);
  let w = h * S.W / S.H;
  // A capture that is not a phone: as wide as fits, and scrolled if it is long.
  if (!S.data.phone) { w = Math.min(availW - 22, S.W); h = w * S.H / S.W; if (h > availH - 22 && S.H < S.W * 1.2) { h = availH - 22; w = h * S.W / S.H; } }
  wrap.classList.toggle("tall", !S.data.phone && h > availH - 22);
  if (w + 22 > availW) { w = availW - 22; h = w * S.H / S.W; }
  S.scale = w / S.W;
  const screen = $("#screen");
  screen.style.width = w + "px"; screen.style.height = h + "px";
  const sp = $("#space");
  sp.style.width = S.W + "px"; sp.style.height = S.H + "px";
  sp.style.transform = `scale(${S.scale})`;
}

// ---------- rendering ----------
function setImage(src) {
  const layers = $("#layers");
  layers.innerHTML = "";
  const img = new Image(); img.src = src; img.alt = ""; img.draggable = false;
  layers.appendChild(img);
}
function preload(src) {
  return new Promise(res => { const i = new Image(); i.onload = () => (i.decode ? i.decode().then(() => res(i), () => res(i)) : res(i)); i.onerror = () => res(i); i.src = src; });
}

function render() {
  const s = cur();
  if (s.size[0] !== S.W || s.size[1] !== S.H) layout();
  document.documentElement.dataset.theme = S.theme;
  $("#screen-name").textContent = screenTitle(s);
  const fs = s.frames.length;
  $("#screen-meta").textContent = `${s.short} · ${stateGraph(S.state).label} · ${S.theme}` + (fs > 1 ? ` · scroll ${S.frame + 1} of ${fs}` : "");
  $("#back").disabled = S.history.length === 0;
  $$("#states button").forEach(b => b.classList.toggle("on", b.dataset.state === S.state));
  const more = $("#more-states"); more.value = PRIMARY.includes(S.state) ? "" : S.state; more.classList.toggle("on", !PRIMARY.includes(S.state));
  $$("#themes button").forEach(b => b.classList.toggle("on", b.dataset.theme === S.theme));
  $("#t-hover").classList.toggle("on", S.hover);
  $("#t-comment").classList.toggle("on", S.commenting);
  document.body.classList.toggle("commenting", S.commenting);
  $("#hot").classList.toggle("show", S.hover);
  renderHot(); renderPins(); renderScrollHint(); renderList(); renderReview(s);
  $("#hintline").innerHTML = S.commenting
    ? "<span><b>Comment mode.</b> Click to drop a pin, drag to box a region.</span><span><kbd>Esc</kbd> leave</span>"
    : "<span>Click the screen to use the app.</span><span><kbd>C</kbd> comment</span><span><kbd>H</kbd> tappable</span><span><kbd>Esc</kbd> back</span>";
  const hash = `#${S.state}/${encodeURIComponent(S.screen)}/${S.theme}/${S.frame}` + (S.build ? `@${S.build}` : "") + `~${S.client}`;
  if (location.hash !== hash) history.replaceState(null, "", hash);
}

function renderHot() {
  const hot = $("#hot"); hot.innerHTML = "";
  const at = new Map();
  cur().links.filter(l => (l.frame || 0) === S.frame && l.box[2] && l.box[3]).forEach(l => {
    const k = l.box.join(); if (!at.has(k)) at.set(k, []); at.get(k).push(l);
  });
  at.forEach(es => {
    const d = document.createElement("div");
    d.className = "h"; d.dataset.label = es[0].label;
    const [x, y, w, h] = es[0].box;
    Object.assign(d.style, { left: x + "px", top: y + "px", width: w + "px", height: h + "px" });
    if (es.every(e => e.kind === "none")) d.classList.add("dead");
    const n = { b: es[0].box, text: es[0].label };
    d.addEventListener("click", ev => { if (S.commenting) return; ev.stopPropagation(); tap(n, es, ev); });
    d.addEventListener("mouseenter", ev => showTip(n, es, ev));
    d.addEventListener("mousemove", ev => moveTip(ev));
    d.addEventListener("mouseleave", hideTip);
    hot.appendChild(d);
  });
}

function edgeWords(e) {
  if (!e) return "Not recorded";
  const to = e.to && G.byId[e.to] ? screenTitle(G.byId[e.to]) : "";
  switch (e.kind) {
    case "back": return "Back";
    case "nav": return "Opens " + to;
    case "overlay": return "Opens a sheet or dialog";
    case "close": return "Closes, back to " + to;
    case "inplace": return "Changes this screen";
    case "none": return e.note || "No visible change";
  }
  return e.kind;
}
function showTip(n, es, ev) {
  if (!S.hover) return;
  const tip = $("#tip");
  const what = es.length > 1 && es[0].value !== undefined ? `Type one of ${es.length} sample values` : edgeWords(es[0]);
  tip.innerHTML = `<b>${esc(nodeLabel(n))}</b><br>${esc(what)}`;
  tip.hidden = false; moveTip(ev);
}
function moveTip(ev) {
  const tip = $("#tip"); if (tip.hidden) return;
  const r = $("#phone-wrap").getBoundingClientRect();
  tip.style.left = (ev.clientX - r.left + 16) + "px"; tip.style.top = (ev.clientY - r.top + 16) + "px";
}
function hideTip() { $("#tip").hidden = true; }

function renderScrollHint() {
  const s = cur(); const sh = $("#scrollhint");
  const n = s.frames.length;
  if (n < 2) { sh.classList.remove("on"); return; }
  sh.classList.add("on");
  const i = sh.querySelector("i");
  i.style.height = (100 / n * 1.4) + "%";
  i.style.top = (S.frame / (n - 1) * (100 - 100 / n * 1.4)) + "%";
}

// ---------- taps and navigation ----------
function ripple(x, y) {
  const r = document.createElement("div"); r.className = "ripple"; r.style.left = x + "px"; r.style.top = y + "px";
  $("#ripples").appendChild(r); setTimeout(() => r.remove(), 500);
}
function toScreenXY(ev) {
  const r = $("#screen").getBoundingClientRect();
  return [(ev.clientX - r.left) / S.scale, (ev.clientY - r.top) / S.scale];
}

function tap(n, es, ev) {
  if (S.busy) return;
  const [x, y] = toScreenXY(ev);
  ripple(x, y);
  hideTip();
  if (!es.length) return toast("This tap was not recorded.");
  if (es[0].value !== undefined) return openTyper(n, es, ev);
  follow(es[0], n);
}

function openTyper(n, es, ev) {
  const t = $("#typer");
  t.innerHTML = `<div class="t-head">Type into ${esc(nodeLabel(n) || "the field")}</div>` +
    es.map((e, i) => `<button data-i="${i}">${esc(e.value)}</button>`).join("");
  const r = $("#phone-wrap").getBoundingClientRect();
  t.style.left = Math.min(ev.clientX - r.left, r.width - 260) + "px"; t.style.top = (ev.clientY - r.top + 10) + "px";
  t.hidden = false;
  $$("button", t).forEach(b => b.addEventListener("click", e2 => { e2.stopPropagation(); t.hidden = true; follow(es[+b.dataset.i], n); }));
  const first = t.querySelector("button"); if (first) first.focus();
}

function follow(e, node) {
  if (e.kind === "back") return goBack();
  if (e.kind === "none") return toast(e.note || "No visible change on this tap.", 1800);
  if (!e.to) return toast("Not recorded.");
  if (!G.byId[e.to]) return jumpAnywhere(e.to);
  go(e.to, e.kind, node, e);
}
function jumpAnywhere(id) {
  const g = S.data.states.find(g => g.screens.some(s => s.id === id));
  return g ? jump(id, 0, S.theme, g.state) : toast("That screen has no capture in this build.");
}

function sheetRect(screen) {
  const s = screen.sheet; if (!s) return null;
  const [x, y, w, h] = s.box;
  return { kind: s.kind, x, y, w, h };
}

async function go(toId, kind, node, link = {}) {
  const from = cur(); const to = G.byId[toId];
  // A tap in a sheet that closes it and opens another page is a navigation.
  if (kind === "close" && to.route !== from.route) kind = "nav";
  let anim = kind;
  let frame = 0;
  const idx = S.history.findIndex(h => h.screen === toId);
  if (kind === "inplace") {
    // Keep the scroll position: the frame whose offset is nearest.
    const off = from.frames[S.frame].offset || 0; let best = 0;
    to.frames.forEach((f, i) => { if (Math.abs((f.offset || 0) - off) < Math.abs((to.frames[best].offset || 0) - off)) best = i; });
    frame = best;
    S.history.push({ screen: S.screen, frame: S.frame });
  } else if (idx >= 0) {
    // Already on the stack: the app pops back to it.
    frame = S.history[idx].frame; S.history = S.history.slice(0, idx);
    if (kind === "nav") anim = "pop";
  } else {
    // A sheet or dialog that closes as it navigates (the menu) is not left on the back stack.
    if (!(kind === "nav" && from.windows > 1 && to.windows < from.windows)) S.history.push({ screen: S.screen, frame: S.frame });
    if (link.motion === "grow" && node) anim = "shared";
  }
  if (kind === "overlay") anim = (sheetRect(to) || {}).kind || "inplace";
  if (kind === "close") anim = "close";
  await transition(from, S.frame, to, frame, anim, node);
}

async function goBack() {
  if (S.busy) return;
  hideTyper();
  if (!S.history.length) return toast("This is where the app starts.", 1200);
  const h = S.history.pop();
  const from = cur(), to = G.byId[h.screen];
  let anim = "pop";
  if (from.windows > to.windows) anim = "close";
  else if (from.route === to.route) anim = "inplace";
  await transition(from, S.frame, to, h.frame, anim);
}

async function transition(from, ff, to, tf, anim, node) {
  S.busy = true;
  const oldSrc = frameImg(from, ff), newSrc = frameImg(to, tf);
  await preload(newSrc);
  const layers = $("#layers");
  const W = S.W, H = S.H;
  const mk = (src) => { const i = new Image(); i.src = src; i.draggable = false; return i; };
  const oldImg = layers.querySelector("img") || mk(oldSrc);
  const newImg = mk(newSrc);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const springy = "cubic-bezier(.2,.9,.25,1)";
  const anims = [];
  const A = (el, kf, o) => { const a = el.animate(kf, { fill: "both", ...o }); anims.push(a.finished.catch(() => {})); };
  S.screen = to.id; S.frame = tf;
  if (reduce || anim === "none") {
    layers.innerHTML = ""; layers.appendChild(newImg);
  } else if (anim === "nav" || anim === "pop") {
    // NavHost: enter fade 220ms after 60ms + spring slide 1/8 (pop: from -1/16); exit fade 140ms + slide.
    layers.appendChild(newImg);
    const inFrom = anim === "nav" ? W / 8 : -W / 16, outTo = anim === "nav" ? -W / 16 : W / 8;
    A(newImg, [{ opacity: 0 }, { opacity: 1 }], { duration: 220, delay: 60, easing: "linear" });
    A(newImg, [{ transform: `translateX(${inFrom}px)` }, { transform: "translateX(0)" }], { duration: 480, easing: springy, composite: "add" });
    A(oldImg, [{ opacity: 1, transform: "translateX(0)" }, { opacity: 0, transform: `translateX(${outTo}px)` }], { duration: 220, easing: "ease-out" });
  } else if (anim === "shared") {
    // The device row grows into the device page (shared bounds, damped spring).
    layers.appendChild(newImg);
    const [x, y, w, h] = node.b;
    const r0 = `inset(${y}px ${W - x - w}px ${H - y - h}px ${x}px round 30px)`;
    A(newImg, [{ clipPath: r0, opacity: .4 }, { clipPath: `inset(0px 0px 0px 0px round 0px)`, opacity: 1 }], { duration: 520, easing: "cubic-bezier(.3,1.15,.45,1)" });
    A(oldImg, [{ opacity: 1 }, { opacity: 0 }], { duration: 260, delay: 80 });
  } else if (anim === "sheet" || anim === "dialog") {
    const r = sheetRect(to, tf);
    const under = mk(newSrc); layers.appendChild(under);
    const front = mk(newSrc); layers.appendChild(front);
    const clip = `inset(${r.y}px ${W - r.x - r.w}px ${H - r.y - r.h}px ${r.x}px round 40px)`;
    front.style.clipPath = clip;
    A(under, [{ opacity: 0 }, { opacity: 1 }], { duration: 240, easing: "ease-out" });
    if (anim === "sheet") A(front, [{ transform: `translateY(${r.h}px)` }, { transform: "translateY(0)" }], { duration: 380, easing: springy });
    else A(front, [{ opacity: 0, transform: "scale(.94)", transformOrigin: "50% 50%" }, { opacity: 1, transform: "scale(1)", transformOrigin: "50% 50%" }], { duration: 220, easing: "ease-out" });
    newImg.remove();
    await Promise.all(anims);
    layers.innerHTML = ""; layers.appendChild(newImg);
    S.busy = false; render(); return;
  } else if (anim === "close") {
    const r = sheetRect(from, ff) || { kind: "dialog", x: 0, y: 0, w: W, h: H };
    layers.innerHTML = ""; layers.appendChild(newImg);
    const front = mk(oldSrc); front.style.clipPath = `inset(${r.y}px ${W - r.x - r.w}px ${H - r.y - r.h}px ${r.x}px round 40px)`;
    const scrim = mk(oldSrc); scrim.style.clipPath = `inset(0 0 ${H - r.y}px 0)`;
    layers.appendChild(scrim); layers.appendChild(front);
    A(scrim, [{ opacity: 1 }, { opacity: 0 }], { duration: 220 });
    if (r.kind === "sheet") A(front, [{ transform: "translateY(0)" }, { transform: `translateY(${r.h}px)` }], { duration: 260, easing: "cubic-bezier(.4,0,1,1)" });
    else A(front, [{ opacity: 1 }, { opacity: 0 }], { duration: 160 });
    await Promise.all(anims);
    scrim.remove(); front.remove();
    S.busy = false; render(); return;
  } else if (anim === "frame") {
    // A scroll: the page body moves, the bars stay.
    const sc = scroller(to) || scroller(from);
    const d = (to.frames[tf].offset || 0) - (from.frames[ff].offset || 0);
    layers.appendChild(newImg);
    if (sc) {
      const [x, y, w, h] = sc.b;
      const clip = `inset(${y}px ${W - x - w}px ${H - y - h}px ${x}px)`;
      const oldBody = mk(oldSrc); oldBody.style.clipPath = clip; layers.appendChild(oldBody);
      newImg.style.clipPath = "";
      const newBody = mk(newSrc); newBody.style.clipPath = clip; layers.appendChild(newBody);
      A(oldBody, [{ transform: "translateY(0)", opacity: 1 }, { transform: `translateY(${-d}px)`, opacity: 0 }], { duration: 260, easing: "cubic-bezier(.2,.8,.2,1)" });
      A(newBody, [{ transform: `translateY(${d}px)`, opacity: 0 }, { transform: "translateY(0)", opacity: 1 }], { duration: 260, easing: "cubic-bezier(.2,.8,.2,1)" });
      await Promise.all(anims);
      oldBody.remove(); newBody.remove(); oldImg.remove();
      S.busy = false; render(); return;
    }
    A(newImg, [{ opacity: 0 }, { opacity: 1 }], { duration: 160 });
  } else {
    // In place, theme or state: a short crossfade.
    layers.appendChild(newImg);
    A(newImg, [{ opacity: 0 }, { opacity: 1 }], { duration: anim === "theme" ? 260 : 180, easing: "ease-out" });
  }
  await Promise.all(anims);
  $$("img", layers).forEach(i => { if (i !== newImg) i.remove(); });
  newImg.getAnimations().forEach(a => a.cancel());
  S.busy = false;
  render();
}

async function scrollBy(dir) {
  const s = cur(); const n = s.frames.length;
  const next = Math.max(0, Math.min(n - 1, S.frame + dir));
  if (next === S.frame || S.busy) return;
  await transition(s, S.frame, s, next, "frame");
}

async function setState(name) {
  if (name === S.state || !stateGraph(name)) return;
  const from = cur(); const fromFrame = S.frame;
  const twin = from.twin, route = from.route;
  S.state = name; G = indexState(stateGraph(name));
  const target = G.screens.find(s => s.twin === twin)
    || G.screens.find(s => s.route === route && s.windows === from.windows) || G.starts[0];
  S.history = historyFor(target);
  await transition(from, fromFrame, target, 0, "theme");
}
async function setTheme(t) {
  if (t === S.theme) return;
  const s = cur(); const old = S.theme; S.theme = t;
  document.documentElement.dataset.theme = t;
  const src = frameImg(s, S.frame, old);
  S.theme = old; const oldImg = src; S.theme = t;
  await preload(frameImg(s, S.frame));
  await transition(s, S.frame, s, S.frame, "theme");
}

/** The stack to a screen: the shortest way there from a start, over the links. */
function historyFor(target) {
  const starts = G.starts.length ? G.starts : G.screens.slice(0, 1);
  if (starts.some(s => s.id === target.id)) return [];
  const came = new Map(starts.map(s => [s.id, null])); const q = starts.map(s => s.id);
  while (q.length && !came.has(target.id)) {
    const id = q.shift();
    (G.out[id] || []).forEach(e => { if (e.to && G.byId[e.to] && !["back", "close"].includes(e.kind) && !came.has(e.to)) { came.set(e.to, id); q.push(e.to); } });
  }
  const hist = [];
  for (let id = came.get(target.id); id; id = came.get(id)) hist.unshift({ screen: id, frame: 0 });
  return hist;
}
async function jump(id, frame = 0, theme = S.theme, state = S.state) {
  hideTyper();
  let from = cur();
  if (state !== S.state) { S.state = state; G = indexState(stateGraph(state)); }
  from = from || G.byId[id];
  const to = G.byId[id]; if (!to) return;
  S.theme = theme;
  S.history = historyFor(to);
  await transition(from, S.frame, to, Math.min(frame, to.frames.length - 1), "theme");
}

// ---------- comments ----------
async function api(method, url, body) {
  const headers = body ? { "Content-Type": "application/json" } : {};
  if (stored("review-token")) headers.Authorization = "Bearer " + stored("review-token");
  else if (body && stored("review-name")) body = { ...body, author: stored("review-name") };
  const r = await fetch(url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return r.json();
}
function stateOf(id) { const g = S.data.states.find(g => g.screens.some(s => s.id === id)); return g ? g.state : null; }
/** A stored comment as the page draws it; `at` is the server's answer for the build shown. */
function fromServer(c) {
  const at = c.at || null;
  const id = at && at.screen ? at.screen : c.screen;
  const state = stateOf(id), g = state && stateGraph(state), screen = g && g.screens.find(s => s.id === id);
  const frame = at && !at.orphan ? at.frame : c.frame || 0;
  const fr = screen && screen.frames[Math.min(frame, screen.frames.length - 1)];
  const sc = scroller(screen);
  const mid = at && !at.orphan ? (at.rect ? at.rect[1] + at.rect[3] / 2 : at.y) : 0;
  const key = c.anchor ? c.anchor.key : null;
  return { ...c, state: state || c.screen.split("/")[1], kind: c.rect ? "region" : "pin", short: c.build,
    node: key ? { key, text: key.slice(key.indexOf(":") + 1) } : null,
    inScroll: !!(sc && mid >= sc.b[1] && mid <= sc.b[1] + sc.b[3]), offset: fr ? fr.offset : 0,
    at: at && at.orphan ? at : at ? { ...at, screen: c.screen, offset: fr ? fr.offset : 0, exact: at.by === "exact" } : null };
}
async function loadComments() {
  const db = await api("GET", "/api/comments?build=" + encodeURIComponent(S.build));
  S.comments = db.comments.filter(c => c.screen.startsWith(S.client + "/")).map(fromServer); S.seq = db.seq;
  renderPins(); renderList();
}
async function poll() {
  try {
    const r = await api("GET", "/api/new?since=" + S.seq);
    if (r.seq !== S.seq && !document.querySelector(".list textarea:focus")) await loadComments();
  } catch (_) {}
}

function nodeAt(x, y, nodes) {
  let best = null;
  nodes.forEach(n => {
    const [nx, ny, nw, nh] = n.b;
    if (x >= nx && x <= nx + nw && y >= ny && y <= ny + nh && nw * nh < S.W * S.H * 0.6 && (!best || nw * nh < best.b[2] * best.b[3])) best = n;
  });
  return best;
}
function slim(n) { return n ? { key: n.key, idx: n.idx, text: n.text, desc: n.desc, tag: n.tag, role: n.role, b: n.b, click: !!n.click } : null; }

function startDraft(ev) {
  const s = cur(); const nodes = frameNodes(s, S.frame);
  const [x0, y0] = toScreenXY(ev);
  const draft = $("#draft"); draft.innerHTML = "";
  let box = null, moved = false;
  const onMove = (e) => {
    const [x, y] = toScreenXY(e);
    if (!moved && Math.hypot(x - x0, y - y0) * S.scale < 6) return;
    moved = true;
    if (!box) { box = document.createElement("div"); box.className = "box"; draft.appendChild(box); }
    const l = Math.min(x, x0), t = Math.min(y, y0);
    Object.assign(box.style, { left: l + "px", top: t + "px", width: Math.abs(x - x0) + "px", height: Math.abs(y - y0) + "px" });
  };
  const onUp = (e) => {
    window.removeEventListener("pointermove", onMove); window.removeEventListener("pointerup", onUp);
    const [x1, y1] = toScreenXY(e);
    const clampX = v => Math.max(0, Math.min(S.W, v)), clampY = v => Math.max(0, Math.min(S.H, v));
    if (moved) {
      const l = clampX(Math.min(x0, x1)), t = clampY(Math.min(y0, y1)), r = clampX(Math.max(x0, x1)), b = clampY(Math.max(y0, y1));
      const rect = [Math.round(l), Math.round(t), Math.round(r - l), Math.round(b - t)];
      const inside = nodes.filter(n => n.b[0] >= l - 4 && n.b[1] >= t - 4 && n.b[0] + n.b[2] <= r + 4 && n.b[1] + n.b[3] <= b + 4 && (n.text || n.desc || n.tag));
      const primary = nodeAt((l + r) / 2, (t + b) / 2, nodes);
      openComposer({ kind: "region", rect, x: Math.round(l), y: Math.round(t), node: slim(primary), nodes: inside.slice(0, 40).map(slim) });
    } else {
      const n = nodeAt(x0, y0, nodes);
      let px = x0, py = y0;
      // Snap: a small node takes the pin at its centre; a large one keeps the click point inside it.
      if (n && n.b[2] < 300 && n.b[3] < 300) { px = n.b[0] + n.b[2] / 2; py = n.b[1] + n.b[3] / 2; }
      if (n) { const sn = document.createElement("div"); sn.className = "snap"; Object.assign(sn.style, { left: n.b[0] + "px", top: n.b[1] + "px", width: n.b[2] + "px", height: n.b[3] + "px" }); draft.appendChild(sn); }
      const pin = document.createElement("div"); pin.className = "pin"; pin.style.left = px + "px"; pin.style.top = py + "px";
      pin.innerHTML = `<span>${nextN()}</span>`; draft.appendChild(pin);
      openComposer({ kind: "pin", x: Math.round(px), y: Math.round(py), node: slim(n), nodes: [] });
    }
  };
  window.addEventListener("pointermove", onMove); window.addEventListener("pointerup", onUp);
}
function nextN() { return S.comments.reduce((m, c) => Math.max(m, c.n), 0) + 1; }
function openComposer(d) {
  const s = cur(); const sc = scroller(s);
  const yRef = d.kind === "region" ? d.rect[1] + d.rect[3] / 2 : d.y;
  d.inScroll = !!(sc && yRef >= sc.b[1] && yRef <= sc.b[1] + sc.b[3]);
  d.scrollRect = sc ? sc.b : null;
  S.draft = d;
  const c = $("#composer");
  $("#composer-n").textContent = nextN();
  $("#composer-node").textContent = d.node ? (d.kind === "region" ? "Region around " : "On ") + `"${nodeLabel(d.node)}"` + (d.node.tag ? ` (${d.node.tag})` : "")
    : (d.kind === "region" ? "Region" : "Pin");
  c.hidden = false;
  const r = $("#screen").getBoundingClientRect();
  const px = r.left + (d.kind === "region" ? d.rect[0] + d.rect[2] : d.x) * S.scale + 18;
  const py = r.top + (d.kind === "region" ? d.rect[1] : d.y) * S.scale - 20;
  c.style.left = Math.min(px, window.innerWidth - 336) + "px";
  c.style.top = Math.max(64, Math.min(py, window.innerHeight - c.offsetHeight - 12)) + "px";
  const ta = $("#composer-text"); ta.value = ""; ta.focus();
}
function closeComposer() { S.draft = null; $("#composer").hidden = true; $("#draft").innerHTML = ""; }
async function saveComposer() {
  const text = $("#composer-text").value.trim();
  if (!S.draft) return;
  if (!S.me) return openSignIn();
  if (!text) { $("#composer-text").focus(); return toast("Write something first.", 1200); }
  const s = cur();
  const body = { build: S.build, screen: s.id, theme: S.theme === "dark" && s.dark ? "dark" : "light", frame: S.frame,
    x: S.draft.x, y: S.draft.y, rect: S.draft.rect || null, text };
  try {
    const c = fromServer(await api("POST", "/api/comments", body));
    await loadComments();
    closeComposer(); S.tab = "screen"; renderTabs(); renderPins(); renderList();
    toast(`Comment ${c.n} saved.`, 1200);
  } catch (e) { toast("Could not save: " + e.message); }
}

/** Where a comment sits in the current frame: content in the scroller moves with the scroll. */
function where(c) { return c.at || { screen: c.screen, frame: c.frame, offset: c.offset, x: c.x, y: c.y, rect: c.rect }; }
function isOrphan(c) { return !!(c.at && c.at.orphan); }
function placeOf(c0) {
  const a = where(c0); const c = { ...c0, x: a.x, y: a.y, rect: a.rect, offset: a.offset };
  const s = cur(); const fr = s.frames[S.frame]; const dy = (c.inScroll ? (c.offset || 0) - (fr.offset || 0) : 0);
  const sc = (scroller(s) || {}).b;
  const visible = (y) => !c.inScroll || !sc || (y >= sc[1] - 2 && y <= sc[1] + sc[3] + 2);
  if (c.kind === "region" && c.rect) {
    const r = [c.rect[0], c.rect[1] + dy, c.rect[2], c.rect[3]];
    return { rect: r, x: r[0], y: r[1], visible: visible(r[1] + r[3] / 2) };
  }
  return { x: c.x, y: c.y + dy, visible: visible(c.y + dy) };
}
function screenComments(id = S.screen) { return S.comments.filter(c => !isOrphan(c) && where(c).screen === id && (c.inScroll || (where(c).frame || 0) === S.frame)); }
function renderPins() {
  const pins = $("#pins"); pins.innerHTML = "";
  if (!G) return;
  screenComments().filter(c => S.showResolved || !c.resolved).forEach(c => {
    const p = placeOf(c); if (!p.visible) return;
    if (p.rect) {
      const m = document.createElement("div"); m.className = "regionmark" + (c.resolved ? " resolved" : "");
      Object.assign(m.style, { left: p.rect[0] + "px", top: p.rect[1] + "px", width: p.rect[2] + "px", height: p.rect[3] + "px" });
      pins.appendChild(m);
    }
    const pin = document.createElement("div");
    pin.className = "pin" + (c.resolved ? " resolved" : "") + (c.theme !== S.theme ? " other" : "") + (S.highlight === c.id ? " hl" : "");
    pin.dataset.id = c.id;
    pin.style.left = p.x + "px"; pin.style.top = p.y + "px";
    pin.title = `${c.n}. ${c.text}`;
    pin.innerHTML = `<span>${c.n}</span>`;
    pin.addEventListener("click", ev => { ev.stopPropagation(); focusCard(c.id); });
    pin.addEventListener("pointerdown", ev => ev.stopPropagation());
    pins.appendChild(pin);
  });
}
function focusCard(id) {
  S.tab = "screen"; renderTabs(); renderList();
  const el = document.querySelector(`.card[data-id="${id}"]`);
  if (el) { el.scrollIntoView({ block: "nearest", behavior: "smooth" }); el.classList.add("hl"); setTimeout(() => el.classList.remove("hl"), 1400); }
}

function ago(t) {
  const d = (Date.now() - new Date(t.replace(/([+-]\d\d)(\d\d)$/, "$1:$2")).getTime()) / 1000;
  if (!isFinite(d)) return t;
  if (d < 60) return "just now"; if (d < 3600) return Math.floor(d / 60) + "m ago"; if (d < 86400) return Math.floor(d / 3600) + "h ago";
  return Math.floor(d / 86400) + "d ago";
}
function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function renderTabs() {
  $$(".tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === S.tab));
}
function renderList() {
  if (!G) return;
  const list = $("#list");
  if (list.querySelector("textarea:focus")) return; // never under someone's typing
  const vis = c => S.showResolved || !c.resolved;
  const mine = screenComments();
  $("#c-screen").textContent = mine.filter(c => !c.resolved).length;
  $("#c-all").textContent = S.comments.filter(c => !c.resolved).length;
  const orphans = S.comments.filter(isOrphan);
  let items = (S.tab === "screen" ? mine : S.comments.filter(c => !isOrphan(c))).filter(vis);
  if (S.tab === "all" && orphans.length) items = items.concat([]);
  if (!items.length && !(S.tab === "all" && orphans.length)) {
    const hidden = (S.tab === "screen" ? mine : S.comments).length;
    list.innerHTML = `<div class="empty">${S.tab === "screen" ? "No comments on this screen yet." : "No comments yet."}` +
      (hidden ? ` ${hidden} resolved hidden.` : "") + `<br><br>Press <b>C</b>, then click the screen to drop a pin, or drag to box a region.</div>`;
    return;
  }
  items = items.slice().sort((a, b) => S.tab === "screen" ? a.n - b.n : (a.state + where(a).screen).localeCompare(b.state + where(b).screen) || a.n - b.n);
  let html = "", lastGroup = null;
  if (S.focus && S.tab === "screen") html += `<div class="grp">Focused: ${esc(S.focus)} only</div>`;
  items.forEach(c => {
    const g = `${where(c).screen} · ${(stateGraph(c.state) || {}).label || c.state}`;
    if (S.tab === "all" && g !== lastGroup) { html += `<div class="grp">${esc(g)}</div>`; lastGroup = g; }
    html += cardHtml(c);
  });
  if (S.tab === "all" && orphans.length) {
    html += `<div class="grp orphan-head">Orphaned in this build <span class="count">${orphans.length}</span></div>`;
    orphans.forEach(c => { html += cardHtml(c); });
  }
  $("#c-orphan").textContent = orphans.length ? `${orphans.length} orphaned` : "";
  list.innerHTML = html;
  bindCards();
}
function cardHtml(c) {
  const node = c.node ? `<span class="nodechip" title="${esc(c.node.key)}">${c.kind === "region" ? "Region: " : ""}${esc(nodeLabel(c.node))}${c.node.tag ? " · " + esc(c.node.tag) : ""}</span>` : (c.kind === "region" ? `<span class="nodechip">Region</span>` : "");
  const who = x => `<b>${esc(x.author)}</b>${x.owner && x.author !== "owner" ? ' <span class="ownermark">owner</span>' : ""} · `;
  const replies = (c.replies || []).map(r => `<div class="reply" data-rid="${r.id}"><div class="card-text">${esc(r.text)}</div>
    <div class="card-meta">${who(r)}${ago(r.time)}${r.edited ? " · edited" : ""}</div>
    <div class="acts"><button data-act="redit">Edit</button><button data-act="rdel" class="del">Delete</button></div></div>`).join("");
  const orphan = isOrphan(c) ? `<div class="orphan-why"><b>Orphaned here.</b> ${esc(c.at.orphan)}. Made on ${esc(c.short || "")}, ${esc(c.screen.split("/").pop())}.</div>` +
    (c.crop ? `<img class="crop" src="/${esc(c.crop)}" alt="">` : "") : "";
  const moved = c.at && !c.at.orphan && !c.at.exact ? ` · re-attached by ${c.at.by}${c.at.stale ? " (screen changed, check the spot)" : ""}` : "";
  return `<div class="card${c.resolved ? " resolved" : ""}${isOrphan(c) ? " orphan" : ""}" data-id="${c.id}">
    <div class="card-top"><div class="n">${c.n}</div><div class="card-body">
      <div class="card-text">${esc(c.text)}</div>
      ${node}${orphan}
      <div class="card-meta">${who(c)}${S.tab === "all" ? "" : esc((stateGraph(c.state) || {}).label || c.state) + " · "}${c.theme} · ${ago(c.time)}${c.edited ? " · edited" : ""}${c.resolved ? " · resolved" : ""}${moved}</div>
      <div class="acts"><button data-act="reply">Reply</button><button data-act="resolve">${c.resolved ? "Reopen" : "Resolve"}</button><button data-act="edit">Edit</button><button data-act="del" class="del">Delete</button></div>
    </div></div>
    ${replies ? `<div class="replies">${replies}</div>` : ""}
  </div>`;
}
function bindCards() {
  $$("#list .card").forEach(card => {
    const id = card.dataset.id; const c = S.comments.find(x => x.id === id);
    card.addEventListener("mouseenter", () => { S.highlight = id; renderPins(); });
    card.addEventListener("mouseleave", () => { S.highlight = null; renderPins(); });
    card.addEventListener("click", async (ev) => {
      if (ev.target.closest("button, textarea")) return;
      if (isOrphan(c)) return toast("This comment has no place in this build. Switch to " + (c.short || "its build") + " to see it in place.");
      const a = where(c);
      if (a.screen !== S.screen || c.state !== S.state || c.theme !== S.theme || a.frame !== S.frame)
        await jump(a.screen, a.frame || 0, c.theme, c.state);
      const pin = document.querySelector(`.pin[data-id="${id}"]`);
      if (pin) { pin.classList.remove("pulse"); void pin.offsetWidth; pin.classList.add("pulse"); }
    });
    $$("button[data-act]", card).forEach(b => b.addEventListener("click", ev => { ev.stopPropagation(); act(b.dataset.act, c, card, b.closest(".reply")); }));
  });
}
function inlineEditor(container, initial, placeholder, onSave) {
  const ta = document.createElement("textarea");
  ta.className = container.classList.contains("replies") ? "reply-area" : "edit-area";
  ta.rows = 2; ta.value = initial; ta.placeholder = placeholder;
  container.appendChild(ta); ta.focus(); ta.setSelectionRange(ta.value.length, ta.value.length);
  const hint = document.createElement("div"); hint.className = "card-meta";
  hint.innerHTML = "<kbd>Enter</kbd> save <kbd>Esc</kbd> cancel"; container.appendChild(hint);
  const done = () => { ta.remove(); hint.remove(); };
  ta.addEventListener("keydown", async (e) => {
    e.stopPropagation();
    if (e.key === "Escape") { done(); renderList(); }
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      const v = ta.value.trim(); if (!v) return;
      try { await onSave(v); done(); renderList(); renderPins(); } catch (err) { toast("Could not save: " + err.message); }
    }
  });
  ta.addEventListener("blur", () => setTimeout(() => { if (document.activeElement !== ta && ta.isConnected && ta.value.trim() === initial.trim()) { done(); renderList(); } }, 150));
}
// A changed comment comes back without its place in this build: keep the one it had.
function replace(c2) { const i = S.comments.findIndex(x => x.id === c2.id); if (i >= 0) S.comments[i] = fromServer({ ...c2, at: S.comments[i].at && { ...S.comments[i].at, screen: undefined } }); S.seq = Math.max(S.seq, c2.seq || 0); }
async function act(what, c, card, replyEl) {
  try {
    if (what === "resolve") { replace(await api("PATCH", `/api/comments/${c.id}`, { resolved: !c.resolved })); renderList(); renderPins(); }
    if (what === "del") {
      if (!confirm(`Delete comment ${c.n}?`)) return;
      await api("DELETE", `/api/comments/${c.id}`); S.comments = S.comments.filter(x => x.id !== c.id); renderList(); renderPins();
    }
    if (what === "edit") {
      const body = card.querySelector(".card-body"); body.querySelector(".card-text").hidden = true;
      inlineEditor(body, c.text, "Comment", async v => replace(await api("PATCH", `/api/comments/${c.id}`, { text: v })));
    }
    if (what === "reply") {
      let box = card.querySelector(".replies");
      if (!box) { box = document.createElement("div"); box.className = "replies"; card.appendChild(box); }
      inlineEditor(box, "", "Reply", async v => replace(await api("POST", `/api/comments/${c.id}/replies`, { text: v })));
    }
    if (what === "redit") {
      const r = c.replies.find(r => r.id === replyEl.dataset.rid); replyEl.querySelector(".card-text").hidden = true;
      inlineEditor(replyEl, r.text, "Reply", async v => replace(await api("PATCH", `/api/comments/${c.id}/replies/${r.id}`, { text: v })));
    }
    if (what === "rdel") {
      if (!confirm("Delete this reply?")) return;
      replace(await api("DELETE", `/api/comments/${c.id}/replies/${replyEl.dataset.rid}`)); renderList();
    }
  } catch (e) { toast("Could not save: " + e.message); }
}

// ---------- flow map ----------
function openMap() {
  $("#map").hidden = false; buildMap();
  const curEl = document.querySelector(".thumb.cur");
  if (curEl) curEl.scrollIntoView({ block: "center", inline: "center" });
}
function closeMap() { $("#map").hidden = true; }
function buildMap() {
  const canvas = $("#map-canvas"); canvas.innerHTML = "";
  const g = G; const depth = {};
  const q = []; (g.starts.length ? g.starts : g.screens.slice(0, 1)).forEach(s => { depth[s.id] = 0; q.push(s.id); });
  const real = e => e.to && g.byId[e.to] && !["back", "none", "error", "unmapped", "external"].includes(e.kind);
  while (q.length) { const id = q.shift(); (g.out[id] || []).filter(real).forEach(e => { if (depth[e.to] == null) { depth[e.to] = depth[id] + 1; q.push(e.to); } }); }
  g.screens.forEach(s => { if (depth[s.id] == null) depth[s.id] = 1; });
  const cols = {};
  g.screens.forEach(s => (cols[depth[s.id]] = cols[depth[s.id]] || []).push(s));
  // Thumbnails take the client's shape: a phone's, or a window's.
  const [sw, sh] = g.screens[0].size;
  const TW = S.data.phone ? 120 : 200, TH = S.data.phone ? 267 : Math.min(267, Math.round(TW * sh / sw)), CW = TW + 100, RH = TH + 63, PAD = 40;
  canvas.style.setProperty("--tw", TW + "px"); canvas.style.setProperty("--th", TH + "px");
  const pos = {};
  let maxY = 0;
  Object.keys(cols).sort((a, b) => a - b).forEach(d => {
    const list = cols[d].sort((a, b) => a.route.localeCompare(b.route) || g.screens.indexOf(a) - g.screens.indexOf(b));
    const head = document.createElement("div"); head.className = "col-head"; head.textContent = d == 0 ? "Start" : `${d} tap${d > 1 ? "s" : ""} in`;
    head.style.left = (PAD + d * CW) + "px"; head.style.top = "16px"; canvas.appendChild(head);
    list.forEach((s, i) => {
      const x = PAD + d * CW, y = 44 + i * RH; pos[s.id] = [x, y]; maxY = Math.max(maxY, y + RH);
      const el = document.createElement("div"); el.className = "thumb" + (s.id === S.screen ? " cur" : ""); el.dataset.id = s.id;
      el.style.left = x + "px"; el.style.top = y + "px";
      const n = S.comments.filter(c => c.screen === s.id && !c.resolved).length;
      const f = frames(s)[0];
      el.innerHTML = `<div class="img"><img loading="lazy" src="${esc(thumbOf(s))}" alt="">${n ? `<span class="badge">${n}</span>` : ""}</div>
        <div class="cap">${esc(screenTitle(s))}<small>${esc(s.short)}${s.frames.length > 1 ? " · scrolls" : ""}</small></div>`;
      el.addEventListener("click", () => { closeMap(); jump(s.id); });
      el.addEventListener("mouseenter", () => litEdges(s.id, true));
      el.addEventListener("mouseleave", () => litEdges(s.id, false));
      canvas.appendChild(el);
    });
  });
  const maxX = PAD + (Object.keys(cols).length) * CW + 40;
  canvas.style.width = maxX + "px"; canvas.style.height = maxY + "px";
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg"); svg.setAttribute("width", maxX); svg.setAttribute("height", maxY);
  const seen = new Set(), into = {};
  g.edges.filter(real).forEach(e => { (into[e.to] = into[e.to] || new Set()).add(e.from); });
  Object.keys(into).forEach(k => { into[k] = into[k].size; });
  g.edges.filter(real).forEach(e => {
    const k = e.from + ">" + e.to; if (seen.has(k) || e.from === e.to) return; seen.add(k);
    const a = pos[e.from], b = pos[e.to]; if (!a || !b) return;
    let x1 = a[0] + TW, y1 = a[1] + TH / 2, x2 = b[0], y2 = b[1] + TH / 2, dPath;
    if (b[0] > a[0]) { const mx = (x1 + x2) / 2; dPath = `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`; }
    else { x2 = b[0] + TW; const bend = 70 + Math.abs(y2 - y1) * 0.08; dPath = `M${x1},${y1} C${x1 + bend},${y1} ${x2 + bend},${y2} ${x2},${y2}`; }
    const p = document.createElementNS(svgNS, "path"); p.setAttribute("d", dPath);
    // Away from a phone, a sidebar makes every screen lead to the same few: draw those faintly.
    p.setAttribute("class", e.kind + (!S.data.phone && into[e.to] > g.screens.length / 2 ? " everywhere" : "")); p.dataset.from = e.from; p.dataset.to = e.to;
    const id = "ah-" + e.kind;
    p.setAttribute("marker-end", `url(#${id})`);
    svg.appendChild(p);
  });
  const defs = document.createElementNS(svgNS, "defs");
  ["nav", "overlay", "close", "inplace"].forEach(k => {
    const m = document.createElementNS(svgNS, "marker");
    m.setAttribute("id", "ah-" + k); m.setAttribute("viewBox", "0 0 8 8"); m.setAttribute("refX", "7"); m.setAttribute("refY", "4");
    m.setAttribute("markerWidth", "7"); m.setAttribute("markerHeight", "7"); m.setAttribute("orient", "auto-start-reverse");
    const p = document.createElementNS(svgNS, "path"); p.setAttribute("d", "M0,0 L8,4 L0,8 z");
    p.setAttribute("style", `fill: var(--${k === "nav" ? "ink" : k === "inplace" ? "sub" : "acc"}); stroke: none; opacity: .7`);
    m.appendChild(p); defs.appendChild(m);
  });
  svg.prepend(defs);
  canvas.prepend(svg);
  canvas.style.transform = `scale(${S.mapZoom})`;
  const edgesN = g.edges.filter(real).length;
  $("#map-sub").textContent = `${stateGraph(S.state).label} · ${S.theme} · ${g.screens.length} screens · ${edgesN} taps that go somewhere`;
}
function litEdges(id, on) {
  $$("#map-canvas path[data-from]").forEach(p => {
    const mine = p.dataset.from === id || p.dataset.to === id;
    p.classList.toggle("lit", on && mine); p.classList.toggle("dim", on && !mine);
  });
}

// ---------- misc ----------
let toastTimer = null;
function toast(msg, ms = 2600) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, ms);
}
function hideTyper() { $("#typer").hidden = true; }
function setCommenting(on) {
  S.commenting = on; if (!on) closeComposer();
  hideTip(); hideTyper(); render();
}

function renderStates() {
  const states = $("#states"); states.innerHTML = "";
  PRIMARY = S.data.states.slice(0, 5).map(g => g.state);
  PRIMARY.forEach((st, i) => {
    const g = stateGraph(st); if (!g) return;
    const b = document.createElement("button"); b.dataset.state = st; b.innerHTML = `${esc(g.label)}<span class="k">${i + 1}</span>`;
    b.title = `${g.label} (${i + 1})`; b.addEventListener("click", () => setState(st)); states.appendChild(b);
  });
  const more = $("#more-states");
  more.hidden = S.data.states.length <= PRIMARY.length;
  $("#state-group").hidden = S.data.states.length < 2;
  more.innerHTML = `<option value="">More states</option>` + S.data.states.filter(s => !PRIMARY.includes(s.state))
    .map((s, i) => `<option value="${esc(s.state)}">${esc(s.label)} (${PRIMARY.length + i + 1})</option>`).join("");
}
function bind() {
  const more = $("#more-states");
  more.addEventListener("change", () => { if (more.value) setState(more.value); more.blur(); });
  $$("#themes button").forEach(b => b.addEventListener("click", () => setTheme(b.dataset.theme)));
  $("#t-hover").addEventListener("click", () => { S.hover = !S.hover; render(); });
  $("#t-comment").addEventListener("click", () => setCommenting(!S.commenting));
  $("#t-map").addEventListener("click", openMap);
  $("#t-help").addEventListener("click", () => { $("#help").hidden = false; });
  $("#help-close").addEventListener("click", () => { $("#help").hidden = true; });
  $("#map-close").addEventListener("click", closeMap);
  $("#map-zoom-in").addEventListener("click", () => { S.mapZoom = Math.min(1.6, S.mapZoom + .15); $("#map-canvas").style.transform = `scale(${S.mapZoom})`; });
  $("#map-zoom-out").addEventListener("click", () => { S.mapZoom = Math.max(.35, S.mapZoom - .15); $("#map-canvas").style.transform = `scale(${S.mapZoom})`; });
  $("#back").addEventListener("click", goBack);
  $$(".tabs button").forEach(b => b.addEventListener("click", () => { S.tab = b.dataset.tab; renderTabs(); renderList(); }));
  $("#show-resolved").addEventListener("change", e => { S.showResolved = e.target.checked; renderList(); renderPins(); });
  $("#composer-save").addEventListener("click", saveComposer);
  $("#composer-cancel").addEventListener("click", closeComposer);
  $("#composer-text").addEventListener("keydown", e => {
    e.stopPropagation();
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); saveComposer(); }
    if (e.key === "Escape") { e.preventDefault(); closeComposer(); }
  });
  $("#space").addEventListener("pointerdown", e => {
    if (!S.commenting || e.button !== 0) return;
    if (S.draft) closeComposer();
    e.preventDefault(); startDraft(e);
  });
  let wheelAcc = 0, wheelLock = 0;
  $("#screen").addEventListener("wheel", e => {
    if (cur().frames.length < 2) return; // nothing to step through: let the page scroll
    e.preventDefault();
    if (Date.now() < wheelLock) return;
    wheelAcc += e.deltaY;
    if (Math.abs(wheelAcc) > 40) { const dir = Math.sign(wheelAcc); wheelAcc = 0; wheelLock = Date.now() + 320; scrollBy(dir); }
  }, { passive: false });
  document.addEventListener("click", e => { if (!e.target.closest("#typer")) hideTyper(); });
  document.addEventListener("keydown", e => {
    if (e.target.matches("textarea, input:not([type=checkbox]), select") || e.metaKey || e.ctrlKey || e.altKey) return;
    const k = e.key;
    if (!$("#help").hidden) { if (k === "Escape" || k === "?" || k === "Enter") $("#help").hidden = true; return; }
    if (!$("#map").hidden) {
      if (k === "Escape" || k === "m" || k === "M") closeMap();
      if (k === "+" || k === "=") $("#map-zoom-in").click();
      if (k === "-") $("#map-zoom-out").click();
      return;
    }
    if (window.extraKey && window.extraKey(e)) return;
    if (k === "Escape") {
      e.preventDefault();
      if (!$("#typer").hidden) return hideTyper();
      if (S.draft) return closeComposer();
      if (S.commenting) return setCommenting(false);
      return goBack();
    }
    if (k === "Backspace") { e.preventDefault(); return goBack(); }
    if (k === "c" || k === "C") return setCommenting(!S.commenting);
    if (k === "h" || k === "H") { S.hover = !S.hover; return render(); }
    if (k === "m" || k === "M") return openMap();
    if (k === "t" || k === "T") return setTheme(S.theme === "light" ? "dark" : "light");
    if (k === "?") { $("#help").hidden = false; return; }
    if (k === "ArrowDown" || k === "j" || k === "PageDown") { e.preventDefault(); return scrollBy(1); }
    if (k === "ArrowUp" || k === "k" || k === "PageUp") { e.preventDefault(); return scrollBy(-1); }
    if (/^[1-9]$/.test(k)) {
      const order = PRIMARY.concat(S.data.states.map(s => s.state).filter(s => !PRIMARY.includes(s)));
      const st = order[+k - 1]; if (st && stateGraph(st)) setState(st);
    }
  });
  window.addEventListener("resize", () => { layout(); });
}

async function loadBuild(id) {
  const [view, gate] = await Promise.all([api("GET", `/api/builds/${id}`), api("GET", `/api/builds/${id}/check`)]);
  S.view = view; S.gate = gate; S.build = view.id; BUILD = view.id;
  $("#brand").textContent = view.title; document.title = view.title + " review";
  const have = [...new Set(view.screens.filter(r => r.url).map(r => r.client))];
  if (!have.includes(S.client)) S.client = Object.keys(view.clients).find(c => have.includes(c)) || have[0];
  useClient(S.client);
  renderBuildPicker();
}
function useClient(client) {
  S.client = client;
  S.data = modelOf(S.view, client);
  S.W = S.data.states[0].screens[0].size[0]; S.H = S.data.states[0].screens[0].size[1];
  S._idx = null;
  document.body.classList.toggle("plain", !S.data.phone);
  renderStates(); renderClients(); renderGate();
  $("#sub").textContent = S.data.subtitle;
  if (S.data.about) $("#about").textContent = S.data.about;
  $("#states-label").textContent = S.data.phone ? "Phone states" : "States";
  $("#focus-open").textContent = S.data.phone ? "Phone" : "Screen";
}
function curBuild() { return S.builds.find(b => b.id === S.build); }
function buildWords(b) { return `${b.branch} · ${b.id.slice(0, 9)} · ${ago(b.time)}`; }
function renderBuildPicker() {
  const sel = $("#build-pick");
  sel.innerHTML = S.builds.map((b, i) => `<option value="${esc(b.id)}">${i === 0 ? "Latest: " : ""}${esc(buildWords(b))}</option>`).join("");
  sel.value = S.build;
  $("#build").textContent = S.build;
  sel.title = curBuild() ? `${curBuild().sha}\n${curBuild().time}` : "";
}
/** Show the screen with this id, or the client's first. */
async function show(screenId, state) {
  S.state = state && stateGraph(state) ? state : stateOf(screenId) || S.data.states[0].state;
  G = indexState(stateGraph(S.state));
  const target = G.byId[screenId] || G.starts[0] || G.screens[0];
  S.screen = target.id; S.frame = Math.min(S.frame, target.frames.length - 1); S.history = historyFor(target);
  layout();
  setImage(frameImg(target, S.frame));
  await loadComments().catch(() => toast("Comments could not be loaded."));
  render();
  if (!$("#map").hidden) buildMap();
  if (S.focus) closeFocus();
}
/** Another build: keep the phone state, theme and (by its twin) the screen. */
async function switchBuild(id) {
  if (id === S.build) return;
  const from = cur(); const twin = from && from.twin, state = S.state;
  await loadBuild(id);
  const g = stateGraph(state) || S.data.states[0];
  const target = g.screens.find(s => s.twin === twin);
  await show(target ? target.id : null, g.state);
  toast(`Showing ${buildWords(curBuild())}`, 1600);
}
async function switchClient(client) {
  if (client === S.client) return;
  useClient(client); S.frame = 0;
  await show(null);
}

async function main() {
  const key = location.hash.match(/^#key=(.+)$/);
  if (key) { stored("review-token", decodeURIComponent(key[1])); history.replaceState(null, "", location.pathname); }
  window.addEventListener("hashchange", () => { if (location.hash.startsWith("#key=")) location.reload(); });
  await whoAmI();
  S.builds = await api("GET", "/api/builds");
  if (!S.builds.length) { $("#screen-name").textContent = "No build has been published yet"; return; }
  const [rest, client] = (location.hash.slice(1) || "").split("~");
  const [hashMain, hashBuild] = rest.split("@");
  const [st, sc, th, fr] = (hashMain || "").split("/");
  S.client = client || "";
  S.theme = th === "dark" ? "dark" : (th === "light" ? "light" : (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  document.documentElement.dataset.theme = S.theme;
  bind();
  // Inline, so the deployment's mark can follow the theme's colours.
  fetch("brand.svg").then(r => r.text()).then(t => { $("#mark").innerHTML = t; });
  await loadBuild(S.builds.find(b => b.id === hashBuild) ? hashBuild : S.builds[0].id);
  S.frame = Math.max(0, +fr || 0);
  await show(sc ? decodeURIComponent(sc) : null, st);
  try { if (!localStorage.getItem("review-help")) { $("#help").hidden = false; localStorage.setItem("review-help", "1"); } } catch (_) {}
  setInterval(poll, 5000);
}
main();
