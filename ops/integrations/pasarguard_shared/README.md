# PasarGuard shared O3 subscription adapter

This image layer adds agent-managed shared Reality/XHTTP and Shadowsocks 2022
endpoints to PasarGuard 5.2.1 and 5.4.1 subscriptions. It keeps PasarGuard's
host and permission rendering in place, then adds only listeners whose
`source_tags` intersect the user's effective `inbounds` list.

For VLESS/XHTTP share links, the adapter preserves the Reality SNI and carries
`scMaxConcurrentPosts` through the link renderer even though that pinned
PasarGuard model does not define a field for it. V2Ray JSON keeps the same
value from the shared listener manifest.

The adapter uses the user's existing VLESS UUID for Reality and derives the
same per-user Shadowsocks 2022 key as the shared-node Xray process. It skips
inactive, locked, expired, and quota-exhausted accounts. Clash Meta, Xray JSON,
and standard link exports can receive Reality/XHTTP; formats that do not
support that transport simply omit that listener. Shadowsocks is appended
where the format supports it.

Install the controller-generated per-panel manifest at
`/var/lib/pasarguard/o3_shared_public.json` in the panel's existing persistent
data volume. The image points `O3_SHARED_SUBSCRIPTION_CONFIG` there. On
deployments with a separate manifest mount, set that variable to its
read-only mount path. Replacing the file changes PasarGuard 5.4.1's
subscription cache key automatically.

Build an image pinned to the same upstream PasarGuard release as the panel:

```sh
docker build -f Dockerfile -t registry.example/pasarguard-o3-shared:5.4.1 .
```

The patcher requires the expected subscription entry points in those releases
and fails the image build if upstream code has drifted. The 5.4.1 adapter also
salts its subscription cache; 5.2.1 has no subscription cache to invalidate.
Review the matching panel compose definition to mount the panel-specific
manifest read-only before rolling the image. Do not copy another panel's
manifest into this container.

This adapter only publishes subscription entries. The O3 agent must first
apply the shared node and the bridge must have converged the panel's users on
each selected node; those are separate gates.
