"""The oracle: compare what a consumer observed with what the model predicts.

`compare(state, observed)` returns the divergences; a key a consumer does not
report is not compared. `shrink(run, actions)` finds the shortest action
sequence that still diverges (delta debugging by chunk removal), replayable in
any consumer because it is just a list of (name, args)."""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import model as m

_OBSERVES = json.loads(Path(__file__).with_name("MAPPING.json").read_text())["observations"]


def decision_of(what: str) -> str:
    """The decision (MAPPING.json) a divergence about `what` belongs to."""
    return _OBSERVES.get(what.split(" ")[0], "rules")


def _same_name(model_name: str, real: str) -> bool:
    if model_name.endswith(m.NAME_SUFFIX):
        stem = model_name[: -len(m.NAME_SUFFIX)]
        return re.fullmatch(re.escape(stem) + r"-[0-9a-f]{4}", real) is not None
    return model_name == real


def names_settled(want: dict, names: dict) -> bool:
    """Every name a viewer lists is the name the model says, signed names
    included: part of what an observation must wait for within the bound."""
    return all(
        _same_name(want["names"].get(v, {}).get(dev), real)
        for v, row in names.items() for dev, real in row.items()
        if want["names"].get(v, {}).get(dev) is not None
    )


def settled(want: dict, l3: dict, names: dict) -> bool:
    """An observation is settled when links AND names agree with the model."""
    return names_settled(want, names) and all(l3[k] == want["l3"][k] for k in l3 if k in want["l3"])


def views_disagree(views: dict) -> list:
    """No stale up, no stale down: for one ordered pair, what `devices` says
    (is it online), what `reach` says (is there a link) and what a real exec
    finds (is the device reached) are three views of one link, so they agree
    whatever the model says. `views` is {"a>b": {"devices": bool, "reach": bool,
    "exec": bool}}; a view a consumer cannot take is left out."""
    bad = []
    for k, v in sorted(views.items()):
        if len(set(v.values())) > 1:
            bad.append({"what": f"views {k}", "model": "devices, reach and exec agree", "real": v})
    return bad


def compare(state: m.State, observed: dict) -> list:
    want = m.expect(state)
    bad = []
    if "members" in observed and sorted(observed["members"]) != sorted(want["members"]):
        bad.append({"what": "members", "model": want["members"], "real": observed["members"]})
    for key in ("l3", "dns", "links", "exec", "send", "join", "reset_empty", "looks_empty", "listing", "empty_listing", "notice", "ignored", "creds", "reset_says"):
        for k, real in (observed.get(key) or {}).items():
            if k in want[key] and want[key][k] != real:
                bad.append({"what": f"{key} {k}", "model": want[key][k], "real": real})
    for viewer, row in (observed.get("names") or {}).items():
        for dev, real in row.items():
            model_name = want["names"].get(viewer, {}).get(dev)
            if model_name is not None and not _same_name(model_name, real):
                bad.append({"what": f"name {viewer} sees {dev}", "model": model_name, "real": real})
    for key in ("exec", "send"):
        for k, real in (observed.get(key) or {}).items():
            if real not in m.OUTCOMES:
                bad.append({"what": f"{key} {k} unnamed outcome", "model": list(m.OUTCOMES), "real": real})
    for dev, acts in (observed.get("owner_actions") or {}).items():
        if dev in want["owner_actions"] and sorted(acts) != sorted(want["owner_actions"][dev]):
            bad.append({"what": f"owner_actions {dev}", "model": want["owner_actions"][dev], "real": acts})
    bad += views_disagree(observed.get("views") or {})
    after = observed.get("join_listing_after")
    if after is not None and after > m.JOIN_SETTLE_BOUND:
        bad.append({"what": "settle join listing", "model": f"<= {m.JOIN_SETTLE_BOUND} s", "real": f"{after} s"})
    # After a heal, a device that had not heard a removal cuts the removed
    # device within one exchange of its link coming back.
    for k, v in sorted((observed.get("heal_cut") or {}).items()):
        if not v.get("within_one_exchange"):
            bad.append({"what": f"heal_cut {k}", "model": "cut within one exchange of the link coming back", "real": v})
    for b in bad:
        b.setdefault("decision", decision_of(b["what"]))
    return bad


def run_sequence(backend, labels, actions, previous=()):
    """Drive `backend` (apply(name, args), observe()) through `actions`, checking
    after every step. Returns None when it all agrees, else
    {"step": i, "action": ..., "divergences": [...]}."""
    s = m.initial(labels, previous)
    backend.start(labels, previous)
    try:
        for i, (name, args) in enumerate(actions):
            try:
                t = m.apply(s, name, args)
            except m.Refused as e:
                return {"step": i, "action": (name, args), "refused": str(e)}
            try:
                backend.apply(name, args, s)
            except Exception as e:  # a command the model says must work did not
                return {"step": i, "action": (name, args), "divergences": [
                    {"what": f"{name} {args} failed", "decision": "rules", "model": "ok",
                     # The whole error: the product's last words are at its
                     # end, and a head cut at 300 characters stopped at
                     # `drop_link(...) ord` (fuzz seed 1587).
                     "real": f"{type(e).__name__}: {e}"}]}
            s = t
            bad = compare(s, backend.observe(s))
            if bad:
                return {"step": i, "action": (name, args), "divergences": bad}
    finally:
        backend.stop()
    return None


def shrink(make_backend, labels, actions, previous=()):
    """The minimal still-failing, still-valid subsequence (chunk removal)."""
    def fails(seq):
        r = run_sequence(make_backend(), labels, seq, previous)
        return bool(r and "divergences" in r)

    def valid(seq):
        s = m.initial(labels, previous)
        for name, args in seq:
            try:
                s = m.apply(s, name, args)
            except m.Refused:
                return False
        return True

    best = list(actions)
    chunk = max(len(best) // 2, 1)
    while chunk >= 1:
        i = 0
        while i < len(best):
            cand = best[:i] + best[i + chunk:]
            if cand and valid(cand) and fails(cand):
                best = cand
            else:
                i += chunk
        chunk //= 2
    return best
