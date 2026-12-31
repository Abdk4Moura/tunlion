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
    const frames = r => r.frames.map((f, i) => ({ img: f.url, thumb: i ? null : r.thumbUrl, offset: f.offset, nodes: nodes(i) }));
    groups.get(key).screens.push({
      id, route: id.split("/").pop().split(".")[0], title: light.title || id.split("/").slice(2).join("/") || id,
      frames: frames(light), dark: themes.dark ? frames(themes.dark) : null, size: light.size,
      short: light.short || light.twin || id.split("/").slice(2).join("/") || id.split("/").pop(),
      windows: light.layer || 1, start: light.start || null, twin: light.twin || id.split("/").slice(2).join("/") || id.split("/").pop(),
      sheet: light.sheet || null, scrollBox: light.scrollBox || null, links: light.links || [],
      status: light.status, theme: light.theme, unapproved: Object.keys(themes).filter(t => themes[t].approved === false), owner: light.owner, source: light.source,
    });
    // A control repeated in several scroll frames is one link; two controls alike are two.
    const perFrame = new Map(), alike = new Map();
    (light.links || []).forEach(l => {
      if (l.kind === "none") return;
      const k = JSON.stringify([l.to, l.kind, l.label, l.value]), f = JSON.stringify([k, l.frame || 0]);
      perFrame.set(f, (perFrame.get(f) || 0) + 1);
      if (perFrame.get(f) > (alike.get(k) || []).length) alike.set(k, [...(alike.get(k) || []), { from: id, to: l.to, kind: l.kind, label: l.label, value: l.value, motion: l.motion }]);
    });
    alike.forEach(list => edges.get(key).push(...list));
  }
  const order = pres.states || [...groups.keys()];
  const states = [...order.filter(s => groups.has(s)), ...[...groups.keys()].filter(s => !order.includes(s))].map(s => {
    const g = groups.get(s), ids = new Set(g.screens.map(x => x.id));
    g.edges = edges.get(s).filter(e => !e.to || ids.has(e.to));
    // A group with no declared way in starts at the screens nothing leads to.
    if (!g.screens.some(x => x.start)) {
      const led = new Set(g.edges.filter(e => e.to && e.to !== e.from).map(e => e.to));
      const roots = g.screens.filter(x => !led.has(x.id));
      (roots.length ? roots : g.screens.slice(0, 1)).forEach(x => { x.start = x.id; });
    }
    return g;
  });
  return { client, label: pres.label || client, subtitle: pres.subtitle || "review", about: pres.about || "", phone: pres.frame === "phone", statusDp: pres.statusBar || 0, navDp: pres.navBar || 0, density: pres.density || 1, states };
}
