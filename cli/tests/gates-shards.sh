#!/usr/bin/env bash
# Reads cli/tests/gates-shards.txt for gates-core.yml.
#
#   gates-shards.sh ids <shard>   the gate ids of one shard (for GATES_ONLY)
#   gates-shards.sh names         the shard names, in suite order
#   gates-shards.sh check         every gate in gates.sh in exactly one shard,
#                                 and the shards in the suite's order
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
FILE="$HERE/gates-shards.txt"
shards() { grep -vE '^\s*(#|$)' "$FILE"; }

case "${1:-}" in
  ids)
    [ -n "${2:-}" ] || { echo "usage: $0 ids <shard>" >&2; exit 2; }
    line="$(shards | awk -F: -v s="$2" '$1 == s { sub(/^[^:]*:[ \t]*/, ""); print }')"
    [ -n "$line" ] || { echo "no shard named '$2' in $FILE" >&2; exit 2; }
    echo "$line"
    ;;
  names)
    shards | cut -d: -f1
    ;;
  check)
    suite="$(grep -oE '^if want [A-Za-z0-9]+' "$HERE/gates.sh" | awk '{print $3}' | tr '\n' ' ')"
    sharded="$(shards | sed 's/^[^:]*:[ \t]*//' | tr -s ' \t\n' ' ')"
    echo "suite:   $suite"
    echo "sharded: $sharded"
    if [ "$(echo $suite)" != "$(echo $sharded)" ]; then
      echo "::error::the shards in gates-shards.txt do not name every gate in gates.sh exactly once, in order" >&2
      exit 1
    fi
    echo "every gate in gates.sh is in exactly one shard ($(echo $suite | wc -w) gates, $(shards | wc -l) shards)"
    ;;
  *)
    echo "usage: $0 ids <shard> | names | check" >&2; exit 2
    ;;
esac
