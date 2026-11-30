# Marzban shared O3 subscription adapter

This adapter layers the shared O3 subscription hook over a pinned Marzban image.
It preserves each user's selected VLESS inbound tags and appends only the shared
listeners whose `source_tags` intersect those permissions. Disabled, locked,
expired, and quota-exhausted users do not receive shared endpoints. The same
UUID is used on the shared VLESS and Shadowsocks listeners.

Build from the control-api repository root, pinning the exact base image used by
the panel:

```sh
docker build -f ops/integrations/marzban_shared/Dockerfile \
  --build-arg MARZBAN_IMAGE=gozargah/marzban:<panel-version> \
  -t registry.example/marzban-o3-shared:<panel-version> .
```

The build patcher checks that the expected subscription entry points are
present and fails closed when upstream code drifts. It installs the shared
module at `/code/app/subscription/o3_shared.py` and the panel-specific manifest
at `/var/lib/marzban/o3_shared_public.json`. Mount that manifest read-only in
each panel container. Never reuse another panel's manifest: it contains only
that panel's scoped endpoints and permission tags.

The V2Ray link and V2Ray JSON exporters support the shared VLESS listeners,
including the port-80 HTTP-camouflage listener with its configured VLESS
encryption value, plus Shadowsocks. Clash, sing-box, and Outline receive the
shared Shadowsocks listener; their current Marzban renderers omit shared VLESS
listeners because they cannot preserve these transport and encryption settings.
The panel's own subscription cache is not used by this Marzban version; the
shared policy is read at render time.

This adapter only publishes subscription entries. The shared O3 agent and
per-panel user bridge must be converged before the panel image is rolled out.
