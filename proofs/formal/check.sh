#!/usr/bin/env bash
# Re-runs the formal membership proof (see proofs/formal/MAPPING.md).
#   1. membership.ivy (fixed design): every invariant inductive, unbounded.
#   1b. control: BMC on the fixed design finds no trace.
#   2. mutants: each fix removed alone must break the proof and give a trace.
#   3. membership_current.ivy (design at d109ccafc): bounded model checking
#      must find a counterexample trace for each listed property.
# Usage: proofs/formal/check.sh [out-dir]   (needs ivy_check from ms-ivy on PATH)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/out}"
bmc_depth="${BMC_DEPTH:-10}"
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail=0

echo "== 1. fixed design: inductive invariants (unbounded)"
if ivy_check "$here/membership.ivy" > "$out/fixed.log" 2>&1 && grep -qx OK <<<"$(tail -1 "$out/fixed.log")"; then
  echo "PROVED membership.ivy ($(grep -c ' PASS$' "$out/fixed.log") obligations)"
else
  echo "FAILED membership.ivy (see $out/fixed.log)"; grep ' FAIL$' "$out/fixed.log" | sort -u || true; fail=1
fi

echo "== 1b. control: BMC on the fixed design finds no trace for any property"
for prop in $(grep -o '^invariant \[[a-z_]*\]' "$here/membership_current.ivy" | sed 's/invariant \[\(.*\)\]/\1/'); do
  sed '/^# SAFETY PROPERTIES/,$d' "$here/membership.ivy" > "$work/f.ivy"
  grep "^invariant \[$prop\]" "$here/membership_current.ivy" >> "$work/f.ivy"
  ivy_check "method=bmc[$bmc_depth]" "$work/f.ivy" > "$out/fixed-bmc-$prop.log" 2>&1 || true
  if grep -q 'found a counter-example' "$out/fixed-bmc-$prop.log"; then
    echo "UNEXPECTED trace for $prop in the fixed design"; fail=1
  elif grep -q '^OK' "$out/fixed-bmc-$prop.log"; then
    echo "no trace  $prop"
  else
    echo "ERROR on $prop (see fixed-bmc-$prop.log)"; fail=1
  fi
done

echo "== 2. mutants of the fixed design (each must fail)"
# name|exact line in membership.ivy|replacement (empty: delete the line)|property
# Each mutant must (a) break the unbounded proof and (b) give a reachable
# trace (BMC) violating the named headline property.
mutants='self-left-counts|    require v ~= d;||no_self_evict
no-own-evidence|    require win(heard(v,d), clk(v));||no_eviction_without_own_silence
future-left|    require le(t, clk(v)) & ~le(t, heard(v,d));|    require ~le(t, heard(v,d));|no_future_or_backdated_left
backdated-left|    require le(t, clk(v)) & ~le(t, heard(v,d));|    require le(t, clk(v));|no_future_or_backdated_left
watch-start-once|    watch(d) := t;||sleep_safe
refusal-is-silence|    heard(v,d) := clk(v);|    if link_up(v,d) { heard(v,d) := clk(v); }|refusal_not_silence_sign
floor-from-any-signer|    require honest(v) & time_obj(c,t) & cred_live(v,c) & le(clk(v), t);|    require honest(v) & le(clk(v), t);|no_time_warp
left-ends-key|    require honest(v) & holds_left(v,s,d,t) & owner_enr(v,s) & s ~= d;|    require honest(v) & owner_enr(v,s) & s ~= d & (exists E. holds_left(v,s,E,t));|no_collateral
evicted-alone|    evicted_at(v,d,t) := true;||no_collateral_membership
sign-unshown|    require accepted(c,a,d);||ask_signs_only_accepted
show-unasked|    require held_on(c,p) & ask_obj(a,d) & owner_enr(p,a);|    require held_on(c,p) & owner_enr(p,a);|ask_signs_only_accepted
cut-by-held-key|    require held(c) -> compromised(c);||held_signs_only_shown
accept-unnumbered|    require shown(c,a,d) & displayed(s,a,d);|    require shown(c,a,d);|honest_screen_own_ask
settle-by-recorder-at|# A9-FIRST-SIGHT: no action re-settles an admission after first sight.|action resettle(v:device, d:device, rd:device, td:time, e:device, re:device, te:time) = { require honest(v) & admitted(v,d) & e ~= d & holds_redeem(v,d,rd,td) & holds_redeem(v,e,re,te) & owner_enr(v,re) & le(te,td) & te ~= td; surplus(v,d) := true; } export resettle|no_displacement'
while IFS='|' read -r name line repl prop; do
  python3 - "$here/membership.ivy" "$work/m.ivy" "$name" "$line" "$repl" <<'PY'
import sys
src, dst, name, line, repl = sys.argv[1:]
lines = open(src).read().split('\n')
n = lines.count(line)
assert n == 1, f"mutant {name}: expected the line once, found {n}"
i = lines.index(line)
if repl:
    lines[i] = repl
else:
    del lines[i]
open(dst, 'w').write('\n'.join(lines))
PY
  if ivy_check "$work/m.ivy" > "$out/mutant-$name.log" 2>&1; then
    echo "SURVIVED mutant $name (the proof does not fail)"; fail=1
  else
    echo "killed  mutant $name: proof fails at $(grep ' FAIL$' "$out/mutant-$name.log" | sed 's/.*: \(.*\) \.\.\. FAIL/\1/' | sort -u | tr '\n' ' ')"
  fi
  sed '/^# SAFETY PROPERTIES/,$d' "$work/m.ivy" > "$work/mb.ivy"
  # The headline property as stated for the current design, or, for one the
  # current design does not violate (no_collateral), as the fixed design states it.
  grep "^invariant \[$prop\]" "$here/membership_current.ivy" >> "$work/mb.ivy" \
    || grep "^invariant \[$prop\]" "$here/membership.ivy" >> "$work/mb.ivy"
  ivy_check "method=bmc[$bmc_depth]" "$work/mb.ivy" > "$out/mutant-$name-trace.log" 2>&1 || true
  if grep -q 'found a counter-example' "$out/mutant-$name-trace.log"; then
    echo "        mutant $name: reachable violation of $prop (mutant-$name-trace.log)"
  else
    echo "SURVIVED mutant $name: no trace violating $prop within $bmc_depth steps"; fail=1
  fi
done <<< "$mutants"

echo "== 3. current design (d109ccafc): bounded counterexamples, depth $bmc_depth"
for prop in $(grep -o '^invariant \[[a-z_]*\]' "$here/membership_current.ivy" | sed 's/invariant \[\(.*\)\]/\1/'); do
  grep -v '^invariant \[' "$here/membership_current.ivy" > "$work/c.ivy"
  grep "^invariant \[$prop\]" "$here/membership_current.ivy" >> "$work/c.ivy"
  ivy_check "method=bmc[$bmc_depth]" "$work/c.ivy" > "$out/current-$prop.log" 2>&1 || true
  if grep -q 'found a counter-example' "$out/current-$prop.log"; then
    echo "violated $prop: $(grep -o 'BMC with bound [0-9]*' "$out/current-$prop.log") (trace in current-$prop.log)"
  else
    echo "NO COUNTEREXAMPLE for $prop within $bmc_depth steps (see current-$prop.log)"; fail=1
  fi
done

exit $fail
