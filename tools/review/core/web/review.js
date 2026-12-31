"use strict";
// What a review adds to the mockup: who you are, the release gate, approvals and clients.
// The server decides every status; this only shows it.
function stored(k, v) { try { return v === undefined ? localStorage.getItem(k) : localStorage.setItem(k, v); } catch (_) { return null; } }

async function whoAmI() {
  S.me = null;
  if (stored("review-token") || stored("review-name")) {
    try { S.me = await api("POST", "/api/whoami", {}); } catch (e) { stored("review-token", ""); toast("That key was not accepted."); }
  }
  $("#t-who").textContent = S.me ? S.me.name + (S.me.owner && S.me.name !== "owner" ? " · owner" : "") : "Sign in";
  $("#readonly").hidden = !!S.me;
  $("#saved").hidden = !S.me;
}
function openSignIn() { $("#signin").hidden = false; $("#signin-text").value = ""; $("#signin-text").focus(); }
async function signIn(given) {
  stored("review-token", ""); stored("review-name", "");
  // A key is a long random string; anything else is a name.
  if (/^[A-Za-z0-9_-]{20,}$/.test(given)) stored("review-token", given);
  else if (given) stored("review-name", given);
  $("#signin").hidden = true;
  await whoAmI();
  if (window.layout && S.data) layout();
}

function renderGate() {
  const g = S.gate, n = S.view.counts, el = $("#gate");
  const bits = [];
  if (n.changed || n.new || n.removed) bits.push([n.changed && `${n.changed} changed`, n.new && `${n.new} new`, n.removed && `${n.removed} removed`].filter(Boolean).join(", "));
  else if (n.first === n.screens) bits.push("first build");
  else bits.push("nothing changed");
  if (g.unapproved.length) bits.push(`${g.unapproved.length} not approved`);
  if (g.missing.length) bits.push(`${g.missing.length} missing`);
  if (g.absentClients.length) bits.push(`no captures: ${g.absentClients.join(", ")}`);
  el.textContent = g.ok ? "✓ Ready" : g.unapproved.length ? `${g.unapproved.length} not approved` : `${g.missing.length + g.absentClients.length} missing`;
  el.title = bits.join(" · ") + " (D)";
  el.classList.toggle("bad", !g.ok);
}
function renderClients() {
  const have = [...new Set(S.view.screens.filter(r => r.url).map(r => r.client))];
  const order = Object.keys(S.view.clients);  // the server's order: config.clients first
  have.sort((a, b) => order.indexOf(a) - order.indexOf(b));
  $("#client-group").hidden = have.length < 2;
  $("#clients").innerHTML = have.map(c => `<option value="${esc(c)}">${esc((S.view.clients[c] || {}).label || c)}</option>`).join("");
  $("#clients").value = S.client;
}
/** Under the screen's name: how it differs from the previous build, and its approval. */
function renderReview(s) {
  const box = $("#review");
  const word = { changed: "Changed", new: "New" }[s.status];
  box.innerHTML = (word ? `<span class="chip st">${word}</span>` : "") +
    s.unapproved.map(t => t === shownTheme(s) ? `<button class="ghost" id="approve">Approve ${esc(t)}</button>`
      : `<span class="chip">${esc(t)} not approved</span>`).join("");
  box.title = [s.owner, s.source].filter(Boolean).join(" · ");
  const b = $("#approve"); if (b) b.addEventListener("click", () => approve(s.id, shownTheme(s)));
}
/** The theme of the capture on the stage: the only one an approval here may cover. */
function shownTheme(s) { return S.theme === "dark" && s.dark ? "dark" : s.theme; }
async function approve(screen, theme) {
  if (!S.me) return openSignIn();
  try {
    const done = await api("POST", `/api/builds/${S.build}/approvals`, { screen, theme });
    toast(done.counts ? "Approved." : "Recorded, but only an approver's approval passes the release check.");
    const at = S.screen, state = S.state, open = !$("#diff").hidden;
    await loadBuild(S.build);
    await show(at, state);
    if (open) { await loadBase(); renderDiff(); }
  } catch (e) { toast("Could not approve: " + e.message); }
}

document.addEventListener("DOMContentLoaded", () => {
  $("#t-who").addEventListener("click", openSignIn);
  $("#clients").addEventListener("change", e => { switchClient(e.target.value); e.target.blur(); });
  $("#signin-ok").addEventListener("click", () => signIn($("#signin-text").value.trim()));
  $("#signin-out").addEventListener("click", () => signIn(""));
  $("#signin-cancel").addEventListener("click", () => { $("#signin").hidden = true; });
  $("#signin-text").addEventListener("keydown", e => {
    e.stopPropagation();
    if (e.key === "Enter") signIn($("#signin-text").value.trim());
    if (e.key === "Escape") $("#signin").hidden = true;
  });
  $("#gate").addEventListener("click", () => openDiff());
});

// No state button may be cut off: when they do not fit, drop the labels, then narrow the pickers.
(() => {
  const states = document.querySelector("#states"), bar = states.closest(".bar");
  const fit = () => {
    bar.classList.remove("tight", "tighter");
    for (const step of ["tight", "tighter"]) if (states.scrollWidth > states.clientWidth) bar.classList.add(step);
  };
  new MutationObserver(fit).observe(bar, { childList: true, subtree: true, characterData: true });
  window.addEventListener("resize", fit);
  document.fonts.ready.then(fit);
})();
