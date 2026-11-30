#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
config_dir="${O3_SHARED_NODE_CONFIG_DIR:-$PWD/config}"
state_dir="${O3_SHARED_NODE_STATE_DIR:-$PWD}"
mkdir -p "$state_dir"
chmod 0700 "$state_dir"
exec 9>"$state_dir/bridge-cycle.lock"
flock -x 9

container=$(docker ps --format '{{.Names}}' | awk '/^o3-web-(green|blue)$/ { if (!name) name=$0 } END {print name}')
test -n "$container"
payload=$(mktemp)
trap 'rm -f "$payload"' EXIT
export_status=0
# Pass the enrollment map through stdin so large panels fit beyond argv limits.
{
    CONFIG_FILE="$config_dir/panels.json" STATE_DIR="$state_dir" python3 -c '
import json, os, time
from pathlib import Path
config = json.loads(Path(os.environ["CONFIG_FILE"]).read_text())
if any(v.get("bulk_all_users") and v.get("platform") == "marzyar" for v in config.values()):
    identities = json.loads((Path(os.environ["STATE_DIR"]) / "marzyar-identities.json").read_text())
    if not 0 <= time.time() - identities["observed_at"] <= 600:
        raise ValueError("Marzyar identity snapshot is stale")
    for panel, value in config.items():
        if value.get("bulk_all_users") and value.get("platform") == "marzyar":
            value["marzyar_identities"] = identities["panels"][panel]
print("import sys\nsys.argv.insert(1, " + repr(json.dumps(config, separators=(",", ":"))) + ")")'
    cat export_live.py
} | docker exec -i "$container" python - "$@" > "$payload" || export_status=$?
if [[ "$export_status" != 0 && "$export_status" != 2 ]]; then
    printf '{}\n' > "$payload"
fi
if [[ -f "$config_dir/node-targets.json" ]] && \
   grep -q '"agent_token_file"' "$config_dir/node-targets.json"; then
    O3_SHARED_NODE_CONFIG_DIR="$config_dir" \
        O3_SHARED_NODE_STATE_DIR="$state_dir" python3 bridge.py < "$payload"
else
    ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 \
        -i "$O3_PILOT_SSH_KEY" "$O3_PILOT_HOST" \
        'python3 /opt/o3-shared-pilot/source/bridge.py' < "$payload"
fi
exit "$export_status"
