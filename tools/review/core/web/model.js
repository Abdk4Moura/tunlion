"use strict";
// The server's generic view of a build, as the shape the page works with: per client, groups
// ("states") of screens with scroll frames, nodes, and the links between screens.
function modelOf(view, client) {
  const pres = view.clients[client] || {};
  const rows = view.screens.filter(r => r.client === client && r.url);
  const byId = new Map();
  rows.forEach(r => { if (!byId.has(r.id)) byId.set(r.id, {}); byId.get(r.id)[r.theme] = r; });
  const groups = new Map(), edges = new Map();
  for (const [id, themes] of byId) {
    const light = themes.light || Object.values(themes)[0];
    const key = light.state || client;
    if (!groups.has(key)) { groups.set(key, { state: key, label: light.stateLabel || key, screens: [] }); edges.set(key, []); }
    const nodes = i => (light.anchors || []).filter(a => (a.frame || 0) === i).map(a => {
      const cut = a.key.indexOf(":");
      return { key: a.key, b: a.box, [a.key.slice(0, cut) === "tag" ? "tag" : a.key.slice(0, cut) === "desc" ? "desc" : "text"]: a.key.slice(cut + 1) };
    });
    const frames = r => r.frames.map((f, i) => ({ img: f.url, offset: f.offset, nodes: nodes(i) }));
    groups.get(key).screens.push({
      id, route: id.split("/").pop().split(".")[0], title: light.title || id.split("/").slice(2).join("/") || id,
      frames: frames(light), dark: themes.dark ? frames(themes.dark) : null, size: light.size,
      windows: light.layer || 1, start: light.start || null, twin: light.twin || id.split("/").slice(2).join("/"),
      sheet: light.sheet || null, scrollBox: light.scrollBox || null, links: light.links || [],
      status: light.status, approved: Object.values(themes).every(r => r.approved !== false), owner: light.owner, source: light.source,
    });
    (light.links || []).forEach(l => {
      if (l.kind !== "none") edges.get(key).push({ from: id, to: l.to, kind: l.kind, label: l.label, value: l.value, motion: l.motion });
    });
  }
  const order = pres.states || [...groups.keys()];
  const states = [...order.filter(s => groups.has(s)), ...[...groups.keys()].filter(s => !order.includes(s))].map(s => {
    const g = groups.get(s), ids = new Set(g.screens.map(x => x.id));
    const seen = new Set();
    g.edges = edges.get(s).filter(e => !e.to || ids.has(e.to)).filter(e => {
      const k = [e.from, e.to, e.kind, e.label, e.value].join("|");
      return seen.has(k) ? false : seen.add(k);
    });
    // A group with no declared way in starts at the screens nothing leads to.
    if (!g.screens.some(x => x.start)) {
      const led = new Set(g.edges.filter(e => e.to && e.to !== e.from).map(e => e.to));
      const roots = g.screens.filter(x => !led.has(x.id));
      (roots.length ? roots : g.screens.slice(0, 1)).forEach(x => { x.start = x.id; });
    }
    g.screens.sort((a, b) => (b.start === "home") - (a.start === "home") || (a.start ? 0 : 1) - (b.start ? 0 : 1));
    return g;
  });
  return { client, label: pres.label || client, phone: pres.frame === "phone", statusDp: pres.statusBar || 0, navDp: pres.navBar || 0, density: pres.density || 1, states };
}
