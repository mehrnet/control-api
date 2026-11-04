# O3 worker protocol policy

The worker launcher inserts a highest-priority BitTorrent-to-blackhole rule for
all client inbounds and enables payload sniffing. Previously unsniffed inbounds
use route-only detection so enabling the policy does not rewrite destinations.
This is basic Xray protocol detection, not a guarantee against encrypted P2P.

Only registered O3 worker containers are eligible. Original Xray binaries are
copied from the exact running image into immutable image-specific paths. The
applied container pins that image ID. Rebuilding desired state retains both the
policy mounts and pinned image, using the original image reference as its lookup
key; unknown image upgrades fail rather than silently discarding protection.
New machines must stage their policy assets before exposing customer listeners.

`stage_worker_protocol_policy.py` produces `protocol-assets.json` for the server's
desired-state directory. `apply_worker_protocol_policy.py` previews changes by
default. `--apply` acquires the normal server writer exclusion and blocks panel
node mutations during maintenance, saves the prior state, and requires complete
listener convergence. Roll out one worker at a time on an unused server first,
then one worker at a time on each customer-facing server. A rendered generation
is not evidence that the receiver applied its content: the receiver plan hash
must match the running state before maintenance is admitted. `verify_worker_protocol_policy.py` inspects the protected configuration via
the running process's inherited file descriptor, not just a panel setting.

Alerts resolve numeric identities using the panel's user-by-ID endpoint and
include configured server/user-facing addresses. Failed or mismatched lookups
remain explicitly unresolved; numeric IDs are never presented as usernames.

Stock Xray access messages contain From, To, status, reason, email and detour;
they do not contain the local outbound socket/NAT source port. Preserving raw
logs does not create that missing field. Installed Xray builds can emit a separate
INFO diagnostic with the destination, local endpoint and remote endpoint. Capture
and correlate that diagnostic with the authenticated user/session; the local
endpoint can still differ from the public endpoint after host NAT. Exact public
port attribution therefore also requires host-side NAT lifecycle records and
final-egress correlation when the route contains relays. An accepted access
message alone does not prove delivery: a blackhole-routed request can be accepted.

Do not enable fleet-wide verbose diagnostics blindly. Validate session joins,
volume and bounded retention on a spare first. The raw archive retains emitted
records; it cannot reconstruct socket details that were never logged.

Older agents check the textual mask `0x3f`, while nftables can print decimal
`63`. This can falsely report observational edge-schema drift. For maintenance,
`--acknowledge-edge-schema-format-warning` requires an operator to verify live
nft JSON tuple types and both sampled protocols, plus the separate billing
meter. Only that single repair reason is admitted, with exact receiver content
equivalence and complete healthy listeners. Other drift remains a hard stop.
Applying state may rebuild the observational table; archive its snapshot first.
Do not use this option to bypass an unexamined accounting failure.
