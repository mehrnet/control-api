#!/usr/bin/env bash
set -euo pipefail
cd /opt/o3-shared-quota
panel=${SSH_ORIGINAL_COMMAND:-}
[[ "$panel" =~ ^pilot-[a-z0-9-]+$ && -f "$panel.json" ]] || exit 64
container=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["container"])' "$panel.json")
exec docker exec -i "$container" python -c "$(cat panel_quota.py)" "$(cat "$panel.json")"
