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
exec docker exec -i "$container" python -c "$(cat panel_quota.py)" "$(cat "$panel.json")"
