#!/usr/bin/env python3
"""Local discovery model (docs/protocol/local-discovery.md).

Discovery adds a rendezvous that needs no server: beacons, unicast probes and
remembered addresses yield candidate addresses, and the existing
authenticated direct-QUIC handshake decides who is at them. The model
enumerates EVERY environment of two devices A and B, either paired (a pair
secret) or fleet siblings (enrolled by the same owner: the fleet secret and an
owner certificate each, no pair secret), plus a stranger M (sees every beacon,
can replay or forge beacons, can own any address, and holds either nothing or
the fleet secret: a former member whose certificate was revoked). B's standing
as A holds it is current, revoked or removed (a cut sibling still holds the
fleet secret). Links form both ways: A dials candidates, and B or M dials A's
listener. Whether a link is "proven" is derived from the key its MAC used
and the fleet-hello on it, never given. It checks:

  ADMIT     a link, dialed or accepted, is admitted only to B with a current
            standing, and only if the far end proved the pair secret, or for
            a sibling a current certificate of A's owner (fleet-hello) on that
            same link: the fleet secret is shared by the whole fleet and
            proves only membership. A beacon tag, a replay or a forged beacon
            never admits anything.
  REACH     with lan on, if some non-circular path between A and B exists and
            A learns an address on it (a beacon over a shared link, a sweep of
            a point-to-point prefix, or a remembered address), A links B with
            route lan, whether or not the server is reachable, siblings as well
            as paired devices (#932), while B's standing is current.
  GUARD     A never dials B at an address carried only by A's own link to B
            (tunlion's overlay address for B); an overlay address carried by a
            link to a third device is dialed.
  NODIAL    A never dials B while B's record is revoked or removed.
  OFF       with lan off (network.transports without lan), nothing is sent,
            nothing is bound, nothing is dialed from remembered addresses.
  QUIET     on an opted-out interface or a public network nothing is sent or
            answered.
  BLIND     nothing a beacon carries is stable across epochs (the port aside,
            see the spec), and nothing names the device.
  HELLO     remembered addresses are learned only from a link whose identity
            is proven: a pair-secret link, or a fleet link once its
            fleet-hello verified. A fleet-secret MAC alone is not proven.
  DISCLOSE  A sends its own hello (presence key, addresses) only on such a
            link.

Run:  python3 proofs/lan_discovery_model.py              (prove)
      python3 proofs/lan_discovery_model.py --self-test  (every mutant must be caught)
"""
import itertools
import sys

MUTANT = None

MUTANTS = (
    "admit_on_tag",          # a recognized beacon tag admits the link
    "dial_circular",         # the overlay address carried by the link to B is dialed
    "skip_third_overlay",    # all overlay addresses dropped, by "name" (tunlion0)
    "off_still_beacons",     # lan off but beacons still go out
    "off_still_dials",       # lan off but remembered addresses are dialed
    "stable_id_in_beacon",   # the beacon carries a device id
    "hello_unproven",        # A learns addresses from any link that passed the MAC
    "answer_public",         # queries answered on a public network
    "sweep_shared_only",     # point-to-point interfaces are never swept
    "remembered_needs_server",  # remembered dial only while the server is up
    "sibling_not_dialed",    # dial targets are only devices with a pair secret
    "no_fleet_listen_key",   # the listener holds no fleet key
    "sibling_admit_on_mac",  # an outbound fleet-secret MAC admits without fleet-hello
    "inbound_admit_on_fleet_mac",  # an inbound fleet-secret MAC admits without fleet-hello
    "hello_sent_on_fleet_mac",     # A sends its hello on a link that only passed the MAC
    "hello_identity_accepts_mac",  # the one "proven" predicate accepts a MAC-only link
    "dial_revoked_sibling",  # dial targets ignore B's standing (revoked or removed)
    "admit_revoked",         # fleet-hello ignores B's standing
)

# ------------------------------------------------------------ environments --

def environments():
    for (relation, standing, m_holds, inbound, server, lan_on, link_kind, remembered,
         overlay_b_circular, overlay_c, stranger_replays, public) in itertools.product(
        ("pair", "sibling"),         # how A and B are related
        ("current", "revoked", "removed"),  # B's standing as A holds it
        ("nothing", "fleet"),        # what M holds (fleet: a revoked ex-member)
        ("none", "B", "M"),          # who dials A's listener
        (False, True),               # signaling server reachable
        (False, True),               # network.transports includes lan
        ("shared", "p2p", "none"),   # the direct path between A and B, if any
        (False, True),               # A remembers an address of B on that path
        (False, True),               # A's candidates include B's overlay address
        (False, True),               # a third device C carries an overlay path to B
        (False, True),               # M replays B's beacon from M's address
        (False, True),               # A's interface is on a public network
    ):
        yield dict(relation=relation, standing=standing, m_holds=m_holds, inbound=inbound,
                   server=server, lan_on=lan_on, link=link_kind, remembered=remembered,
                   circ=overlay_b_circular, third=overlay_c, replay=stranger_replays,
                   public=public)

# ------------------------------------------------------------- the system --

def beacon(device, epoch):
    """What a presence beacon of `device` carries in `epoch`: fresh values
    only. Modelled as a tuple of field origins."""
    fields = [("nonce", "fresh", epoch), ("tag", "fresh", epoch), ("port", "default")]
    if MUTANT == "stable_id_in_beacon":
        fields.append(("id", device))
    return fields

def entitled(env):
    """B is one A should link: a paired device whose record is live, or a
    sibling whose certificate is current and whose record A still holds."""
    return env["standing"] == "current"

def run(env):
    """Returns the observable outcome of A trying to reach B, and of whoever
    dials A's listener (inbound)."""
    out = dict(sent=[], answered=[], dialed=[], links=[])
    lan = env["lan_on"]
    sibling = env["relation"] == "sibling"
    standing = env["standing"]
    # Dial targets (lan_glue::dial_targets): a paired device by its pair
    # secret while its record is live; a sibling by the fleet secret while A
    # holds a current record for it.
    if sibling:
        targeted = MUTANT != "sibling_not_dialed" and (standing == "current" or MUTANT == "dial_revoked_sibling")
    else:
        targeted = standing == "current"
    # Sending: beacons on a shared, non-public interface; sweep on p2p.
    sends = lan or MUTANT == "off_still_beacons"
    quiet = env["public"] and MUTANT != "answer_public"
    if sends and not quiet:
        if env["link"] == "shared":
            out["sent"].append("beacon")
        if env["link"] == "p2p" and MUTANT != "sweep_shared_only":
            out["sent"].append("probe")
    if lan and not quiet:
        out["answered"].append("query")
    # Candidates A learns for B.
    cands = []
    if lan and not env["public"] and targeted:
        if env["link"] == "shared":
            cands.append(("B", "path"))                     # B's beacon
        if env["link"] == "p2p" and MUTANT != "sweep_shared_only":
            cands.append(("B", "path"))                     # B answered the sweep
        if env["replay"]:
            cands.append(("M", "replayed"))                 # M replays B's tag from M
    dial_remembered = (lan or MUTANT == "off_still_dials") and (env["server"] or MUTANT != "remembered_needs_server")
    if dial_remembered and targeted and env["remembered"] and env["link"] != "none":
        cands.append(("B", "path"))
    if dial_remembered and targeted and env["circ"]:
        cands.append(("B", "overlay-of-B"))
    if dial_remembered and targeted and env["third"]:
        cands.append(("C", "overlay-via-C"))                # C relays to B
    # The guard: route ownership, not interface name.
    kept = []
    for who, kind in cands:
        if kind == "overlay-of-B" and MUTANT != "dial_circular":
            continue
        if kind.startswith("overlay") and MUTANT == "skip_third_overlay":
            continue
        kept.append((who, kind))
    out["dialed"] = kept

    # Keys. A holds B's pair secret while B's record is live (lan_glue::keys
    # drops revoked records; a removed record is gone). A's listener holds
    # the fleet secret when A is in a fleet. B holds its pair secret, or the
    # fleet secret whatever its standing; M holds the fleet secret or nothing.
    a_pair_key = not sibling and standing == "current"
    a_fleet_key = sibling and MUTANT != "no_fleet_listen_key"
    def mac(far):
        if far == "B" and a_pair_key:
            return "pair"
        holds_fleet = (far == "B" and sibling) or (far == "M" and env["m_holds"] == "fleet")
        if a_fleet_key and holds_fleet:
            return "fleet"
        return None
    # fleet-hello on the link: a certificate chaining to A's owner, not
    # revoked (device_cert_revoked) and admitted by the roster
    # (sibling_admissible: a removed device is not). M's was revoked.
    def hello_verified(far):
        if far != "B":
            return False
        return standing == "current" or MUTANT == "admit_revoked"
    # The one "proven" predicate (lan_glue::hello_identity): the pair secret
    # proved it, or the fleet-hello on this very link verified.
    def proven(m, far):
        if MUTANT == "hello_identity_accepts_mac":
            return m is not None
        return m == "pair" or (m == "fleet" and hello_verified(far))
    def link(far, direction):
        m = mac(far)
        if m is None:
            return
        if MUTANT == "admit_on_tag":
            admitted = True
        elif m == "pair":
            admitted = True
        else:
            admitted = hello_verified(far) \
                or (MUTANT == "sibling_admit_on_mac" and direction == "out") \
                or (MUTANT == "inbound_admit_on_fleet_mac" and direction == "in")
        p = proven(m, far)
        sent = p or (MUTANT == "hello_sent_on_fleet_mac" and m is not None)
        learned = p or (MUTANT == "hello_unproven" and m is not None)
        out["links"].append(dict(far=far, dir=direction, mac=m, admitted=admitted,
                                 hello_sent=sent, learned=learned))
    # Outbound: C forwards to B over its own link, so the far end is B.
    for who, kind in kept:
        if kind == "overlay-of-B":
            # Only exists while the A-B link is up; dialing it to build that
            # link can never succeed.
            continue
        far = {"B": "B", "C": "B", "M": "M"}[who]
        if MUTANT == "admit_on_tag":
            out["links"].append(dict(far=far, dir="out", mac="tag", admitted=True,
                                     hello_sent=False, learned=False))
            continue
        link(far, "out")
    # Inbound: B or M dials A's listener (it is bound whenever lan is on).
    if lan and env["inbound"] != "none":
        link(env["inbound"], "in")
    return out

# ------------------------------------------------------------- properties --

def check(env, out):
    bad = []
    ent = entitled(env)
    ok_far = lambda l: l["far"] == "B" and ent
    if any(l["admitted"] and not ok_far(l) for l in out["links"]):
        bad.append("ADMIT: admitted a device that never proved the secret and a current standing")
    path = env["link"] != "none" or env["third"]
    learnable = (env["link"] == "shared" and not env["public"]) or \
                (env["link"] == "p2p" and not env["public"]) or \
                (env["remembered"] and env["link"] != "none") or env["third"]
    reached = any(l["admitted"] and l["far"] == "B" and l["dir"] == "out" for l in out["links"])
    if env["lan_on"] and ent and path and learnable and not reached:
        bad.append("REACH: a usable path existed and A did not link B")
    if ("B", "overlay-of-B") in out["dialed"]:
        bad.append("GUARD: dialed B over B's own overlay address")
    if env["lan_on"] and ent and env["third"] and ("C", "overlay-via-C") not in out["dialed"]:
        bad.append("GUARD: dropped a real path through a third device")
    if not ent and any(w in ("B", "C") for w, _ in out["dialed"]):
        bad.append("NODIAL: dialed B while its record is revoked or removed")
    if not env["lan_on"] and (out["sent"] or out["dialed"] or out["answered"]):
        bad.append("OFF: lan is off and something was sent or dialed")
    if env["public"] and (out["sent"] or out["answered"]):
        bad.append("QUIET: sent or answered on a public network")
    b1, b2 = beacon("A", 1), beacon("A", 2)
    stable = [f for f in b1 if f in b2 and f[0] != "port"]
    if stable or any(f[0] == "id" for f in b1):
        bad.append("BLIND: a beacon carries a stable or naming value")
    if any(l["learned"] and not ok_far(l) for l in out["links"]):
        bad.append("HELLO: learned addresses from a link whose identity is not proven")
    if any(l["hello_sent"] and not ok_far(l) for l in out["links"]):
        bad.append("DISCLOSE: sent A's addresses on a link whose identity is not proven")
    return bad

def prove():
    n = 0
    for env in environments():
        n += 1
        bad = check(env, run(env))
        if bad:
            return False, n, env, bad
    return True, n, None, None

def main():
    global MUTANT
    if "--self-test" in sys.argv:
        MUTANT = None
        ok, n, env, bad = prove()
        if not ok:
            print(f"FAIL baseline: {bad} in {env}")
            return 1
        missed = []
        for m in MUTANTS:
            MUTANT = m
            ok, _, _, bad = prove()
            print(f"  mutant {m:<24} {'caught: ' + bad[0] if not ok else 'MISSED'}")
            if ok:
                missed.append(m)
        MUTANT = None
        if missed:
            print(f"FAIL: mutants not caught: {missed}")
            return 1
        print(f"ok: {len(MUTANTS)} mutants caught; baseline holds over {n} environments")
        return 0
    ok, n, env, bad = prove()
    if not ok:
        print(f"FAIL: {bad}\n  in {env}")
        return 1
    print(f"ok: ADMIT REACH GUARD NODIAL OFF QUIET BLIND HELLO DISCLOSE hold over {n} environments")
    return 0

if __name__ == "__main__":
    sys.exit(main())
