"""The fixed journeys: one per bug the owner found by hand. Each is a list of
(name, args) the model accepts; every consumer runs them first, then the
random sequences. The comment says which build must fail."""

# Code join, then owner add, then L3 between every pair.
# FAILS on aebf1777 (the announce waited on a fleet certificate a device that
# became a primary later never earns), PASSES on 14dca12b.
CODE_JOIN_THEN_OWNER_ADD = [
    ("setup", {"d": "a"}),
    ("code_join", {"d": "b"}),
    ("code_join", {"d": "c"}),
    ("owner_add", {"d": "b"}),
    ("ping_ip", {"a": "a", "b": "b"}),
    ("ping_ip", {"a": "b", "b": "c"}),
    ("ping_ip", {"a": "c", "b": "a"}),
]

# Signed names: an owned key names its device, a rename moves the name on
# every device, DNS follows.
SIGNED_NAMES = [
    ("setup", {"d": "a"}),
    ("owned_join", {"d": "b"}),
    ("code_join", {"d": "c"}),
    ("rename", {"d": "c"}),
    ("ping_name", {"a": "a", "b": "c"}),
    ("ping_name", {"a": "b", "b": "c"}),
]

# Reset of legacy state: a device with leftover files from an older build is
# reset and its config dir is empty; it can join again as a fresh device.
RESET_LEGACY = [
    ("setup", {"d": "a"}),
    ("code_join", {"d": "b"}),
    ("reset_device", {"d": "b"}),
    ("code_join", {"d": "b"}),
    ("ping_ip", {"a": "a", "b": "b"}),
]

# Exec refusal reasons: without a grant the refusal says "not-granted", with
# it the exec succeeds, after the revoke it refuses again, a removed device
# says "revoked", an offline one "offline".
EXEC_REASONS = [
    ("setup", {"d": "a"}),
    ("owned_join", {"d": "b"}),
    ("exec", {"a": "a", "b": "b"}),
    ("grant", {"a": "a", "b": "b"}),
    ("exec", {"a": "a", "b": "b"}),
    ("revoke", {"a": "a", "b": "b"}),
    ("exec", {"a": "a", "b": "b"}),
    ("offline", {"d": "b"}),
    ("exec", {"a": "a", "b": "b"}),
    ("online", {"d": "b"}),
    ("remove", {"d": "b"}),
    ("exec", {"a": "a", "b": "b"}),
]

# A device that joined with a group join key is a member through the key, not
# one of the owner's devices; it still reaches the others and they reach it.
# (F54: no fixed journey ran group_join; the DNS agent's a<>c divergence after
# setup a, group_join c came from the random sequences.)
GROUP_JOIN = [
    ("setup", {"d": "a"}),
    ("group_join", {"d": "c"}),
    ("ping_ip", {"a": "a", "b": "c"}),
    ("ping_ip", {"a": "c", "b": "a"}),
    ("ping_name", {"a": "a", "b": "c"}),
    ("ping_name", {"a": "c", "b": "a"}),
]

# A restart of a device is not a change of mesh: the device is the same member
# under the same name and still reaches, and is reached by, the others.
RESTART = [
    ("setup", {"d": "a"}),
    ("owned_join", {"d": "b"}),
    ("restart", {"d": "b"}),
    ("ping_ip", {"a": "a", "b": "b"}),
    ("ping_name", {"a": "b", "b": "a"}),
    ("restart", {"d": "a"}),
    ("ping_ip", {"a": "b", "b": "a"}),
]

JOURNEYS = {
    "code_join_then_owner_add": (["a", "b", "c"], CODE_JOIN_THEN_OWNER_ADD),
    "signed_names": (["a", "b", "c"], SIGNED_NAMES),
    "reset_legacy": (["a", "b"], RESET_LEGACY),
    "exec_reasons": (["a", "b"], EXEC_REASONS),
    "group_join": (["a", "c"], GROUP_JOIN),
    "restart": (["a", "b"], RESTART),
}


# ----------------------------------------------------------------- fleet-shaped
# A journey that starts from a history the real fleet has, not from fresh
# meshes: (labels, previous, actions). `previous` names the devices that run
# the PREVIOUS build (the last release, or the parent commit: --previous-tunlion
# or RULEBOOK_PREVIOUS_BIN) until an `upgrade` step moves them. The histories
# are made by the flows that make them, never by writing files:
#   1  legacy_join   the previous build's invitation file (`add --for device
#                    --out`, `join FILE`): a delegated record (caps [transfer],
#                    an expiry), NOT a member and not one of the owner's devices
#   2  reset_device, then a join again: the owner still lists the abandoned key
#   3  upgrade       one device on the previous build while the others moved
# Reach by IP and name is observed for every pair after every step; after each
# stage every ordered pair also runs a real exec, and the oracle compares the four membership answers (listing, hello and
# announce, the "another owner" notice) and the three views of every link
# (devices, reach, exec).

def _probes(labels):
    out = []
    for a in labels:
        for b in labels:
            if a != b:
                out.append(("exec", {"a": a, "b": b}))
    return out


# (a) Upgrade in place of a fleet with histories 1, 2 and 3.
FLEET_UPGRADE = [
    ("setup", {"d": "a"}),
    ("legacy_join", {"d": "b"}),
    ("code_join", {"d": "c"}),
    ("reset_device", {"d": "c"}),
    ("code_join", {"d": "c"}),
    ("grant", {"a": "a", "b": "c"}),
    *_probes(["a", "b", "c"]),
    ("upgrade", {"d": "a"}),       # the owner first: the others still on the previous build
    *_probes(["a", "b", "c"]),
    ("upgrade", {"d": "b"}),
    *_probes(["a", "b", "c"]),
    ("upgrade", {"d": "c"}),
    *_probes(["a", "b", "c"]),     # the delegated b is no member: its listing, admission and exec say so, as before the upgrade
    ("remove", {"d": "b"}),        # the one owner action the core offers for it
    *_probes(["a", "c"]),
]

# (b) One device stays on the previous build while the others move to the one
# under test. Owner decision 2026-12-24: two builds hold no link, so the fleet
# is made on the previous build (an old device cannot join an upgraded mesh)
# and a and b upgrade; every pair with c is refused with "version". Last, a
# fresh device on the previous build tries to join the upgraded mesh: refused
# with "version" (`cross_join`).
FLEET_MIXED = [
    ("setup", {"d": "a"}),
    ("code_join", {"d": "b"}),
    ("code_join", {"d": "c"}),
    ("grant", {"a": "a", "b": "c"}),
    *_probes(["a", "b", "c"]),
    ("upgrade", {"d": "a"}),
    ("upgrade", {"d": "b"}),
    *_probes(["a", "b", "c"]),
    ("restart", {"d": "a"}),
    ("owner_add", {"d": "b"}),
    *_probes(["a", "b", "c"]),
    ("cross_join", {"d": "d"}),
]

FLEET_JOURNEYS = {
    "fleet_upgrade": (["a", "b", "c"], ["a", "b", "c"], FLEET_UPGRADE),
    "fleet_mixed": (["a", "b", "c", "d"], ["a", "b", "c", "d"], FLEET_MIXED),
}
