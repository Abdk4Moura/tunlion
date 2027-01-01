#!/bin/sh
# demo-app's tests: TAP lines, exit nonzero on a failure.
n=0; fail=0
check() { n=$((n+1)); if [ "$2" = "$3" ]; then echo "ok $n - $1"; else echo "not ok $n - $1"; fail=1; fi; }
check "greets the world by default" "$(./greet)" "hello, world"
check "greets by name" "$(./greet ada)" "hello, ada"
check "exits 0" "$(./greet x >/dev/null; echo $?)" "0"
echo "$n tests, $([ $fail = 0 ] && echo all passed || echo FAILED)"
exit $fail
