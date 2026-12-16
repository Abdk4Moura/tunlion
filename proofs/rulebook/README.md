# Mesh rule book

One model of the mesh as state machines (`model.py`), three consumers:

1. the exhaustive check (`python3 -m proofs.rulebook graph --devices N`);
2. the simulator fuzzer, over JSON lines (`serve`, below);
3. the real mesh (`real.py`: daemons on this host or in network namespaces
   with kernel L3; the GitHub workflow `mesh-matrix.yml`).

The oracle (`oracle.py`) compares each consumer's observation with
`model.expect(state)` after every step and shrinks a failing sequence.

## serve (cwd = repo root)

    python3 -m proofs.rulebook serve --devices a,b,c,d

One JSON object per line in, one per line out:

    {"op":"reset"}
    {"op":"enabled"}                          -> {"actions":[{"name":..,"args":{..}}]}
    {"op":"step","action":{"name":..,"args":{..}}}
                                              -> {"ok":true,"state":S,"expect":E} | {"ok":false,"refused":why}
    {"op":"check","observed":O}               -> {"ok":bool,"divergences":[{"what","model","real"}]}
    {"op":"coverage"}                         -> {"covered":N,"total":M,"edges":[..],"histories":[..]}

Actions: setup, code_join, group_join, owned_join, owner_add, rename, remove,
grant, revoke, restart, offline, online, partition, heal, reset_device, exec,
send, ping_ip, ping_name. Args are device labels: `d`, or `a` and `b`.

## The observation O (omit what you cannot observe)

    members      ["a","b"]                      devices the engine counts members
    l3           {"a>b": true}                  a reaches b over L3 by IP
    dns          {"a>b": true}                  a resolves b's signed name
    links        {"a>b": "up|suspect|down|none"}
    names        {"a": {"b": "dovm"}}           viewer -> device -> name shown
    exec, send   {"a>b": "ok|not-granted|not-member|offline|revoked"}
    reset_empty  {"a": true}                    config dir empty after reset
    looks_empty  {"a": true}                    every read verb on a fresh dir leaves it empty

Canonical outcomes (`model.OUTCOMES`): `ok`, `not-granted` (production
`Code::NotGranted`), `not-member` (a peer the engine does not count),
`offline` (no live link), `revoked` (`Code::Revoked`, `Code::CertRevoked`).
Anything else is itself a divergence: no refusal is unnamed.

## Coverage

Edge = (state-key, action name); state-key = sorted (history, online) pairs,
partition bit, any-grant bit. `enumerate_graph(n)` is M. Reports read
"N of M edges", and the ordered history path of each device.

## MAPPING and DISCOVERY

`MAPPING.json` is the ONE file that says, for each decision, which model
function mirrors it, which one code function makes it, and which test fails when
it is made twice (the six older guard files are in it too). The oracle stamps
each divergence with its decision (`observations`).

    python3 -m proofs.rulebook mapping     # the file agrees with the tree (exit 1 if not)
    python3 -m proofs.rulebook discover    # rewrites DISCOVERY.md

`DISCOVERY.md` counts, in every language the repo has (Rust, Kotlin, JavaScript,
Python), where a decision is made a second time, and lists the OPEN violations
per surface owner. A decision with no code yet says PLANNED (`owner_ceremony`).
