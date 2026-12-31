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

# A removed device holds no name. The owner removes c, c is reset and joins
# again by code with no name given: it keeps the name it announces. FAILS on
# 1722ab51 (fuzz root seed 2662): the removed device's leftover pairing record
# still held "dev-c", so the new device was signed "dev-c-<key>".
REMOVED_NAME_IS_FREE = [
    ("setup", {"d": "b"}),
    ("owned_join", {"d": "c"}),
    ("remove", {"d": "c"}),
    ("reset_device", {"d": "c"}),
    ("code_join", {"d": "c"}),
]

# An owner credential no other store holds is listed nowhere. a takes an
# owner key while cut off and is reset before the heal; c takes one while cut
# off and b removes it. Neither cred_add ever reaches b, so b's `owner list`
# says 2/2 live throughout. The model said 3/3 after the reset and 3/4 at the
# end (mesh-matrix fuzz user seed 2180 on 8859366a: setup b, owned_join a,
# partition a, owner_add a, reset_device a, heal; the real mesh said 2/2).
# At the last heal c is told of its removal by b's refusal. FAILED on
# 7aabfc3d on the userspace lane (mesh-matrix run 52980034562): c dropped the
# notice each refusal carried on a link it had not proven yet, and the oracle
# read c's listing before a later refusal told it.
UNRECORDED_OWNER_CREDENTIAL = [
    ("setup", {"d": "b"}),
    ("owned_join", {"d": "a"}),
    ("owned_join", {"d": "c"}),
    ("partition", {"d": "a"}),
    ("owner_add", {"d": "a"}),
    ("reset_device", {"d": "a"}),
    ("heal", {}),
    ("partition", {"d": "c"}),
    ("owner_add", {"d": "c"}),
    ("remove", {"d": "c"}),
    ("heal", {}),
]

# A rename signed after another holds. The owner renames c twice within a
# second; both were dated that second and the tie went by hash, so every
# device, the owner included, kept the first name (mesh-matrix fuzz root seed
# 1061 on b1b06b3b: a, joined after, saw dev-c-r1 where the model says
# dev-c-r2). FAILS on b1b06b3b when the two renames share a second and the
# hashes fall against the second one.
RENAME_TWICE = [
    ("setup", {"d": "c"}),
    ("rename", {"d": "c"}),
    ("send", {"a": "c", "b": "b"}),
    ("rename", {"d": "c"}),
    ("code_join", {"d": "a"}),
    ("reset_device", {"d": "a"}),
]

JOURNEYS = {
    "code_join_then_owner_add": (["a", "b", "c"], CODE_JOIN_THEN_OWNER_ADD),
    "signed_names": (["a", "b", "c"], SIGNED_NAMES),
    "reset_legacy": (["a", "b"], RESET_LEGACY),
    "exec_reasons": (["a", "b"], EXEC_REASONS),
    "group_join": (["a", "c"], GROUP_JOIN),
    "restart": (["a", "b"], RESTART),
    "removed_name_is_free": (["a", "b", "c"], REMOVED_NAME_IS_FREE),
    "unrecorded_owner_credential": (["a", "b", "c"], UNRECORDED_OWNER_CREDENTIAL),
    "rename_twice": (["a", "b", "c"], RENAME_TWICE),
}

