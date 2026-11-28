#!/usr/bin/env bash
# Verify the documented edge.env port pair actually starts.
#
# Regression guard: EDGE_ADMIN_LISTEN and EDGE_LISTEN must differ, so the
# documented example keeps the data plane on :80 and management on :8081.
# Getting this wrong makes every node installed from edge.env.example fail at
# startup with "EDGE_ADMIN_LISTEN must differ from EDGE_LISTEN".
set -uo pipefail
cd /home/lagran/lagran || exit 1
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

DOC_LISTEN=$(sed -n 's/^EDGE_LISTEN=//p' edge.env.example)
DOC_ADMIN=$(sed -n 's/^EDGE_ADMIN_LISTEN=//p' edge.env.example)
DOC_AGENT=$(sed -n 's/^AGENT_URL=//p' edge.env.example)
echo "example: EDGE_LISTEN=$DOC_LISTEN EDGE_ADMIN_LISTEN=$DOC_ADMIN AGENT_URL=$DOC_AGENT"

[[ "$DOC_LISTEN" != "$DOC_ADMIN" ]] || { echo "FAIL: example ports are identical"; exit 1; }

DOC_LISTEN_PORT=${DOC_LISTEN##*:}
DOC_ADMIN_PORT=${DOC_ADMIN##*:}
[[ "$DOC_ADMIN_PORT" == "8081" ]] || { echo "FAIL: documented admin port is $DOC_ADMIN_PORT, want 8081"; exit 1; }
[[ "$DOC_AGENT" == *":$DOC_ADMIN_PORT" ]] || {
  echo "FAIL: AGENT_URL ($DOC_AGENT) does not point at the admin port $DOC_ADMIN_PORT"
  exit 1
}

# A real start with the documented pair. Binding :80 needs root, so map the
# documented data port onto a high port while keeping the management port.
DATA_PORT="${DATA_PORT:-18099}"
LOG=$(mktemp)

CONTROL_URL= \
EDGE_LISTEN="127.0.0.1:$DATA_PORT" \
EDGE_ADMIN_LISTEN="127.0.0.1:$DOC_ADMIN_PORT" \
AGENT_URL="http://127.0.0.1:$DOC_ADMIN_PORT" \
AGENT_TOKEN=port-check-token \
CACHE_BACKEND=memory \
RUST_LOG=lagran_edge=info \
  timeout 12 ./target/debug/lagran-edge >"$LOG" 2>&1
STATUS=$?

if grep -q 'must differ from EDGE_LISTEN' "$LOG"; then
  echo "FAIL: start rejected the documented port pair"
  tail -5 "$LOG"
  rm -f "$LOG"
  exit 1
fi

if grep -q 'cannot bind EDGE_ADMIN_LISTEN' "$LOG"; then
  echo "SKIP: management port $DOC_ADMIN_PORT is already in use on this host"
  rm -f "$LOG"
  exit 0
fi

# timeout kills it, so a non-zero exit is expected; what matters is that the
# listener came up on the documented management port.
if grep -q "edge management listener started" "$LOG"; then
  echo "ok: management listener started on :$DOC_ADMIN_PORT"
else
  echo "FAIL: management listener never started"
  tail -10 "$LOG"
  rm -f "$LOG"
  exit 1
fi

if [[ "$STATUS" -ne 0 && "$STATUS" -ne 124 ]]; then
  echo "FAIL: edge exited with $STATUS"
  tail -10 "$LOG"
  rm -f "$LOG"
  exit 1
fi

rm -f "$LOG"
echo "ALL EDGE PORT CHECKS PASSED"