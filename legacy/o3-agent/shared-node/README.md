# Shared O3 node

The legacy pilot below runs a separate shared Xray container on DE4. Fleet mode
makes this runtime a first-class O3-agent workload: every active physical O3
node runs one agent-managed `o3-shared-node` container, with one Xray process
and a configurable set of VLESS and Shadowsocks listeners. The agent publishes
only declared client ports, keeps its management listener on loopback, and
reconciles the shared container with the rest of that node's desired state.

Panel users remain isolated by `(panel_id, user_id)`. The controller discovers
eligible O3 panels from inventory, projects each panel's active VLESS users and
effective inbound permissions, and applies a node-scoped snapshot through the
authenticated O3 agent. Xray user counters are collected separately from each
node, accumulated in a durable idempotent ledger, then imported into the
existing Ozone billing meter per panel. The shared runtime itself does not
settle wallets or apply quota multipliers.

## Agent-managed fleet mode

Fleet mode is opt-in through the controller setting `shared_o3_node`. Start
from `fleet.example.json`, replace the image with the pushed image's immutable
digest, and add one `node_configs` entry for every active physical O3 node ID.
Each node entry contains that node's private Reality material and complete Xray
core template. `inbounds` is the shared listener catalog. It supports VLESS/TCP
with HTTP camouflage (normally public port 80), VLESS/Reality/XHTTP (normally
443), and Shadowsocks over TCP/UDP (normally 8118). Each listener declares its
public host port, container port, protocol, and transport binding. A listener's
Xray tag and container port must match its node template. Static clients are
rejected. For VLESS/TCP, the node template's VLESS decryption value and HTTP
request path are copied into standard link and Xray JSON subscriptions; other
exporters omit that listener if they cannot represent the custom encryption.

`panel_scopes` limits which shared listeners a panel can use. If omitted, the
`default_panel_inbounds` list applies. `source_tag_patterns` maps each shared
listener to the source panel inbound tags that grant that listener. Optional
`panel_source_tag_patterns` overrides those patterns per panel, and
`panel_nodes` restricts a panel to selected physical nodes. Panels that become
O3-enabled later are discovered on the next physical-state build. A newly
registered physical O3 node is deliberately held out until its node-specific
Reality/core template is added; a build fails closed while an active node is
missing configuration.

For a staged rollout, set `rollout_node_ids` to the nodes currently cleared for
the shared listeners and `rollout_panel_ids` to the panels currently cleared
for enrollment. `rollout_user_allowlist` can further restrict both user
enrollment and rendered subscription entries to one named canary user per
panel during validation.
Complete core templates are still required for every active physical node, so
inventory drift remains fail-closed; only the selected nodes receive the shared
container and only the selected panels receive snapshots, stats scopes, and
subscription manifests. Omitting either rollout allowlist selects the full
corresponding active inventory. Add the legacy pilot node only after its
existing listeners have drained and its final counters have been collected.

For each physical node, `build_physical_state.py` writes the shared container,
private materials, published-port bindings, and panel scopes into the normal
O3 desired state. The agent's `/v1/plan` shows the change; applying the desired
state creates or reconciles the container through the normal agent lifecycle.
Each node template also supplies its public address, subscription label,
Reality public key, and complete private Xray config.
The config mount is read-only and separate from the persistent user-state
mount. The agent management API proxies only panel-scoped user/usage requests
to the container and requires both the agent bearer token and a node-specific
shared token.

The same state build refreshes `shared-node-fleet/node-targets.json` and
`panels.json`. Fleet targets use loopback HTTP URLs behind OpenSSH control
tunnels to each node's agent API; they never send panel or agent bearer tokens
over public HTTP. The controller must have a management identity and pinned
SSH host keys for every enrolled node. Configure the identity with
`O3_SHARED_NODE_SSH_IDENTITY_FILE` and host keys with
`O3_SHARED_NODE_SSH_KNOWN_HOSTS`; strict host-key checking stays enabled. The
control connection is reused and exits after 45 seconds without a sync.
The optional private `ssh-identities.json` in the fleet configuration directory
maps node IDs to absolute identity-file paths for nodes that use a different
SSH key. Nodes absent from the map use the configured default identity.
Run `run_bridge.sh` on the controller on its normal short sync interval to refresh
complete user snapshots. Per-node target scopes prevent a panel's users from
being copied onto nodes outside `panel_nodes`.
`controller_meter.py poll` reads every node target concurrently, keys
cumulative counters by node/panel/user/core epoch, and combines node deltas
before creating idempotent minute receipts. `controller_meter.py settle` seals
closed minutes; `publish_usage.py` replays receipts into the canonical Ozone
meter, where the existing wallet reconciler applies the panel's Ozone rate.
Keep the bridge, poll, settle, and publish jobs enabled together; don't
separately charge the shared ledger receipts.

`ops/deploy/install_o3_shared_node_fleet.sh` copies the versioned controller
jobs from the running production image and installs their systemd units. It is
install-only by default; use `--enable` only after the generated fleet targets
and panel scopes are present. The collector ledger lives in
`/var/lib/o3-shared-node-fleet`, separate from the legacy pilot ledger. The
publish timer stays idle until a reviewed `billing-cutover.json` is installed.

This runtime and billing path do not create panel subscription hosts. The
state builder writes a private per-panel manifest under
`shared-node-fleet/subscriptions/<panel-id>.json`, containing only endpoints
allowed for that panel and their source-inbound permission tags. Install the
correct file in the panel's configured manifest path: Marzyar/Marzdar use
`/var/lib/marzban/o3_shared_public.json`; the PasarGuard adapter uses
`/var/lib/pasarguard/o3_shared_public.json` by default. The Marzyar/Marzdar exporter
hook emits Reality/XHTTP and Shadowsocks 2022 entries for V2Ray links and
V2Ray JSON; it emits Shadowsocks entries for Clash, sing-box, and Outline,
which do not support the XHTTP transport used by the shared Reality listener.
The hook salts subscription-cache keys with the manifest timestamp and size,
so replacing the file invalidates old rendered links.

The Shadowsocks credential format follows the method configured on the
listener. For a `2022-*` method, the server key is derived from a persistent
controller seed and shared across that listener's nodes; each user's key is
derived from their existing VLESS UUID and the shared inbound tag, and the URI
uses `method:server-key:user-key`. For `chacha20-ietf-poly1305`, the derived
per-user key is the complete password; no Shadowsocks 2022 server key is
emitted. The VLESS UUID remains the stable account identity for both
transports.

The exporter integration covers the version-pinned Marzban/Marzyar adapter in
`ops/integrations/marzban_shared/` and PasarGuard 5.2.1/5.4.1 image adapters in
`ops/integrations/pasarguard_shared/`. Building an adapter does not install it
in a running panel: the correct per-panel manifest must be mounted read-only
in that panel's subscription container and the matching image rolled out.
Generating a manifest alone does not activate the exporter hook.

For the deployed panel master, `publish_manifests.py` periodically sends the
seven generated manifests over a dedicated SSH key restricted to
`receive_manifests.py`. The receiver validates the panel set and listener
shape, then updates each panel's own mounted file. Its allowlist and fixed
paths must be extended when adding another panel; its key must never be granted
an interactive shell. Panel-specific endpoint hostnames and labels can be set
in each node's `panel_public_addresses` and `panel_subscription_labels` maps.

To add a future shared inbound, add its declaration and matching per-node
Xray inbound template/credentials, then rebuild and review the affected node
plans. Adding a panel with existing source inbounds needs no per-panel user
enrollment; it is discovered from inventory and receives a panel-scoped
snapshot on the next bridge cycle.

## Start a pilot

1. Create a private configuration directory outside the repository. Copy `core.example.json` to `core.json` there. Fill in the VLESS decryption value and the REALITY target, server name, private key, and short ID. Keep the corresponding client encryption value and REALITY public key for subscriptions. The example uses direct egress. Any extra outbounds and routing policy belong in this same template.
2. Add `panels.json`. Replace the example tokens with separate random values of at least 32 ASCII characters. Use a permissions-restricted directory and files.

   ```json
   {
     "marzyar-pilot": {"token": "REPLACE_WITH_RANDOM_TOKEN", "inbounds": ["o3-80", "o3-443"]},
     "pasarguard-pilot": {"token": "REPLACE_WITH_ANOTHER_RANDOM_TOKEN", "inbounds": ["o3-80", "o3-443"]}
   }
   ```

3. Run `O3_NODE_CONFIG=/absolute/path/to/config docker compose up -d --build` from this directory. The Compose default binds everything to loopback. Set `O3_HTTP_PORT` and `O3_REALITY_PORT` to free ports for local testing. For public client traffic, set `O3_BIND_IP` to the selected node address and use ports 80 and 443. The management endpoint remains loopback-only. Reach it through an SSH tunnel or a verified HTTPS reverse proxy. The raw Xray API stays inside the container.

## Sync users

`sync.py` projects users from a generated Xray node configuration. Supply the complete user set for that panel and map the selected VLESS tags to the shared listeners. Use the Marzyar profile to extract the database user ID from its generated `id.username` identity. For Pasarguard, pass `--identities` with an email-to-user-ID JSON mapping when the exported email is different from the stable panel ID. If a panel uses multiple source cores, assemble the selected inbounds with unique source tags and publish one snapshot.

```sh
# Supply O3_SYNC_TOKEN from the panel's secret store before invoking the sender.
python3 sync.py marzyar /private/generated-marzyar.json \
  --panel marzyar-pilot --url http://127.0.0.1:62050 --revision 1 \
  --map PANEL_RAW_TAG=o3-80 --map PANEL_XHTTP_TAG=o3-443

python3 sync.py pasarguard /private/generated-pasarguard.json \
  --panel pasarguard-pilot --url http://127.0.0.1:62050 --revision 1 \
  --map PANEL_RAW_TAG=o3-80 --map PANEL_XHTTP_TAG=o3-443
```

An adapter can also write directly to `PUT /v1/panels/<id>/users` with that panel's bearer token. A snapshot is shaped like this:

```json
{
  "revision": 1,
  "users": [{"user_id": "42", "uuid": "eb91cf88-2304-4ec2-b9d9-62620f16581d", "inbounds": ["o3-80", "o3-443"]}]
}
```

Revisions increase per panel. Retrying the same revision and payload is safe. HTTP 202 means the node durably accepted the snapshot. HTTP 200 confirms that Xray applied it. One reconciler applies pending snapshots and retries a partially applied update against the actual Xray user set. The state volume has an exclusive writer lock. Use an empty user array at a higher revision to revoke the panel's users. Omitted users are removed from the listener for new sessions. A UUID can appear on both listeners for the same user. Two different billing identities cannot claim the same UUID.

## Usage and scope

`GET /v1/panels/<id>/usage` returns cumulative Xray user counters for the caller's panel. The `epoch` changes when the core restarts. Reads leave the counters intact. User snapshots persist across container recreation via the state volume. Keep that volume when upgrading.

`GET /v1/node/stats` is a read-only management endpoint for the controller. Put a distinct bearer token in the node config file `stats-token` and set `O3_NODE_ID` to the expected managed node ID. The endpoint returns the core epoch, observation time, readiness, convergence, listener state, requested and applied panel revisions, and cumulative per-user bytes. Statistics remain readable during updates once the node has applied its first snapshot. Listener connection counts are established TCP sockets. XHTTP can use multiple sockets for a session. The management API stays on loopback and the DE4 collector uses a persistent SSH tunnel.

The sample core uses one egress policy for both listeners. Existing subscriptions with separate location selectors need an explicit routing design before being migrated.

## Live panel canary and usage

The controller runs `run_bridge.sh` on a timer. It uses `export_live.py` inside an O3 web container with existing panel credentials. The controller's `panels.json` maps shared pilot panel IDs to the controller panel ID, platform, and exact username. `enroll_canaries.py` verifies the active Ozone fleet and provisions the marked `o3sharedpilot` user for each panel. The controller fetches those users with bounded concurrency and sends their snapshots to DE4 over SSH. Disabled, expired, quota-exhausted, or deleted canaries are removed at the next successful sync. A failed panel read skips that panel's update. This bridge enrollment uses the shared management API. Native Nodes-page registration requires protocol support for Marzyar/Marzdar and PasarGuard.

The controller's canary sync timer waits 10 seconds between runs. Separately, the controller runs `controller_meter.py poll` every five seconds against DE4. It commits all panels in a node sample, their deltas, and the accepted sample timestamp in one SQLite transaction. Older samples and replays leave totals unchanged. A new core epoch starts new counters while preserving past totals. The collector rejects a retired epoch that reappears. Xray's counters are in memory, so bytes since the last successful read can be lost on an abrupt core restart.

### Event delivery and minute receipts

`events.py` listens on controller loopback port 48912 behind the HTTPS route `/internal/o3-shared-pilot/events/<pilot-panel-id>`. Keep the panel secrets in a private `event-secrets.json` beside `panels.json`. The receiver accepts the panel's change notification, checks its secret and canary username, and starts `o3-shared-pilot-event-sync@<pilot-panel-id>.service`. Run that service with `run_bridge.sh <pilot-panel-id>`. It reads authoritative panel state even for a replayed or out-of-order notification. The event and periodic bridges use the same controller lock. The 10-second periodic timer recovers missed events.

The controller runs `controller_meter.py settle` at second 15 of each UTC minute. It finalizes completed minutes into `minute_receipts`, with upload and download bytes, the Ozone shadow rate of USD 1.75 per decimal TB, the charge in microdollars, and a fractional carry. One row per panel and minute and a shared controller ledger lock make repeat runs idempotent. Use this table or the underlying minute usage rollup as a source for verification, without summing them together. DE4 holds live counters and user state. The ledger and pricing code live on the controller.

### Panel quota write-back

For opted-in pilot panels, the controller creates quota outbox entries in the same transaction as the raw byte checkpoints. `quota_delivery.py` sends pending entries in observation order per panel over a dedicated SSH key, with up to three panels in flight. Restrict the key to `receive_quota.sh` on the panel host, with forwarding disabled. The receiver looks up the container, pinned canary database ID, and quota coefficient from the private configuration for each authorized panel. Running `panel_quota.py` with `--initialize` creates the receipt and progress tables and returns the ID of the marked canary.

The panel receiver holds a database write lock while it applies the coefficient and updates the user and admin usage with the receipt. It acknowledges the exact outbox IDs only after commit. A retry after a lost acknowledgment reuses the receipt, and fractional bytes carry forward within a quota period. Quota write-back is prospective from opt-in.

Samples carry the observation interval. A late interval from before the latest recorded reset, or one that spans the reset, is preserved in `o3_shared_quota_reset_review` and excluded from the current quota. The raw bytes stay available for wallet billing and wholly post-reset samples proceed. Production enrollment requires all panel reset paths to acquire the same user lock and preserve the reset watermark, including bulk resets.

### Ozone wallet pilot

`publish_usage.py` publishes closed minutes into the canonical Ozone meter. The publisher has an independent UTC cutover and cursor for each opted-in panel. Adding a panel preserves the existing cutovers and only publishes usage from that panel's own cutover onward. The importer checks the dedicated DE4 listeners for legacy-meter overlap and inserts each immutable minute in the same transaction as its canonical traffic increments. The ordinary Ozone wallet reconciler charges those bytes with the panel's other canonical traffic using the current tariff.

The pilot uses separate ingress ports from the existing routes. For a future migration that reuses an ingress path, stop admitting traffic on the old route, drain its sessions, and confirm the final legacy meter sample before enabling the replacement on shared ingress. The importer checks for overlap and holds on a conflict. Native per-node quota history and general enrollment are outside the pilot.

### Bulk quota resets

The panel receiver reads both native single-user reset history and the latest
per-user bulk reset from `o3_shared_bulk_reset`. Initialize the receiver schema
before installing `bulk_reset.py` as `app.db.o3_bulk_reset` and applying
`install_bulk_reset.py` to the panel's own source. Restart the panel process
to load the hook. The bulk operation records the affected database user IDs
in the same transaction that clears usage, including users already at zero.
On panel image upgrades, reapply the hook to the incoming version of the
panel source and verify it before replacing the version-specific bind mount.
