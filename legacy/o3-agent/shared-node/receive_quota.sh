#!/usr/bin/env bash
set -euo pipefail
cd /opt/o3-shared-quota
panel=${SSH_ORIGINAL_COMMAND:-}
case "$panel" in
    pilot-[a-z0-9-]*|aex|fardad|kovira-lite|n9ne|netping|netping-hybrid|sanly) ;;
    *) exit 64 ;;
esac
[[ "$panel" =~ ^[a-z0-9-]+$ && -f "$panel.json" ]] || exit 64
container=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["container"])' "$panel.json")
# Docker exec processes survive a disconnected SSH client. Bound execution in
# the container itself so controller retries cannot accumulate orphan writers.
exec docker exec -i "$container" timeout --signal=TERM --kill-after=5s 90s python -c "$(cat panel_quota.py)" "$(cat "$panel.json")"
