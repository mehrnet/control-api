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
listener convergence. Roll out on an unused server first, then one server at a
time. `verify_worker_protocol_policy.py` inspects the protected configuration via
the running process's inherited file descriptor, not just a panel setting.

Alerts resolve numeric identities using the panel's user-by-ID endpoint and
include configured server/user-facing addresses. Failed or mismatched lookups
remain explicitly unresolved; numeric IDs are never presented as usernames.

Stock Xray access messages contain From, To, status, reason, email and detour;
they do not contain the local outbound socket/NAT source port. Preserving raw
logs does not create that missing field. Exact attribution requires Xray-side
user/session-to-socket instrumentation plus host-side NAT lifecycle records.
