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

JOURNEYS = {
    "code_join_then_owner_add": (["a", "b", "c"], CODE_JOIN_THEN_OWNER_ADD),
    "signed_names": (["a", "b", "c"], SIGNED_NAMES),
    "reset_legacy": (["a", "b"], RESET_LEGACY),
    "exec_reasons": (["a", "b"], EXEC_REASONS),
}
