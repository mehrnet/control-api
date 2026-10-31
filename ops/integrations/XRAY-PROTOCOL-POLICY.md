# O3 worker protocol policy

The official panel/core templates can also serve unrelated nodes. Do not use
panel-wide core-save/restart endpoints to enforce an O3-only policy.

`legacy/o3-agent/cmd/xray-policy` is a static Go launcher mounted exclusively
on owned O3 worker containers. It enables payload sniffing on client inbounds,
adds a first-priority BitTorrent-to-blackhole rule, then execs the exact retained
Xray binary. Existing clients, ports, keys, routes and API inbounds are preserved.
Already-enabled destination override behavior is retained; newly enabled sniffing
uses routeOnly. The private transformed config lives in an unlinked inherited
file descriptor, so configurations do not accumulate on disk. GeoIP/geosite
lookup retains the original executable's asset directory or standard shared root.
Encrypted/obfuscated BitTorrent may evade protocol recognition. This is not a
claim that all torrent traffic is detectable.

## Staged rollout

1. Build and test with the legacy agent Go module:
   `go test ./cmd/xray-policy` and
   `CGO_ENABLED=0 go build -trimpath -o xray-policy ./cmd/xray-policy`.
2. Stage it as `/var/lib/o3/bin/xray-policy-v1` (0755) on each selected server.
   Run `ops/scripts/stage_worker_protocol_policy.py` there to retain original
   binaries separately for Marzban, PasarGuard and 3x-ui workers. Do not extract
   an already-installed launcher as the real Xray. Keep the original assets.
3. In the active controller container, preview
   `python ops/scripts/apply_worker_protocol_policy.py --server SERVER_ID`.
   Review the exact O3 worker replacement list; then pass `--apply`.
   The utility backs up the prior generation, checks the receiver generation,
   and rejects unrelated container actions. Ports, DNS and routing assignments
   are unchanged. Never apply simultaneously with another operation on that server.
4. Wait for agent reconciliation. Reconnect only the affected panel node IDs
   recorded in `o3_panel_node_registrations` if the panel has not reattached them.
   Avoid retries while a reconnect is still executing.
5. Run `ops/scripts/verify_worker_protocol_policy.py` on the server. Require all
   running workers to have a protected actual Xray config and their TCP listeners.
   Verify a backup server first; then roll customer-facing servers one at a time.

Existing desired-state rebuilds retain installed policy mounts. An image change
on a protected server requires restaging/reviewing its actual Xray binary first;
the builder rejects an unrecognized replacement image. New servers require this
explicit staging step before production admission. General observation mode stays
on; this is a narrowly authorized worker policy rollout.

Rollback uses the paired `protocol-before-GENERATION.json` retained beside the
controller's desired state, admitted with a fresh generation after reviewing the
receiver plan. Keep both launcher and original binaries during rollback. Do not
restore old generations or change panel registrations to roll back a mount.
