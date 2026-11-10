# Netping transport canary

Netping is the isolated O³ test panel at https://panel.1c3.ir.

Run run.py prepare to create replacement subdomain DNS records. Configure Caddy
and the persistent subscription URL prefix before run.py publish. Publication
updates host labels, CDN metadata, DNS record identities and the registry.
Unrelated services and mail on 1c3.ir are preserved.

reset.py requires an explicit destructive reset request. It backs up Netping,
deletes all users, removes legacy VMess inbounds, SOCKS outbounds and stale node
registrations, and retains the managed CDN infrastructure. It clears the deleted
monitoring subscription. No users are automatically recreated.

Run inside the active controller container. Private backups are mode 0600 in the
controller data directory; never commit credentials or subscription links.
Other panels and remote legacy machines are outside scope.

Baseline labels describe the inspected Marzyar client export, including POST as
the default upload method. Recheck exports after upgrades. Refresh IP labels
when rotating the shared CDN address pool.

The Netping Caddy block must redirect /dashboard to /dashboard/ before proxying.
Granian otherwise emits an HTTP redirect behind TLS termination. The script
fix_dashboard_redirect.py validates and reloads Caddy on the shared master.

panel.1c3.ir is Cloudflare-proxied because direct dashboard connections stalled
from the local network while controller-origin checks succeeded. Only the panel
record is proxied; transport aliases remain DNS-only. proxy_dashboard.py preserves
the original record before enabling the proxy. Controller checks through the
Cloudflare edge returned 200; local network reachability still needs confirmation.

Netping config addresses now use raw de1.bcdn.w4r.app / fi1.bcdn.w4r.app
and equivalent central records. direct_addresses.py updates only config hosts
and controller CDN metadata. The dashboard and subscription prefix remain
https://panel.1c3.ir; no dashboard alias on bcdn.w4r.app is required.

Netping now exports literal CDN IPv4 addresses (operator request). raw_ips.py
reads the current central A records and preserves SNI, HTTP Host, paths and
transport settings. Central DNS names remain in each variant's target metadata.
Raw IP exports will not follow subsequent central DNS rotations automatically.

clone_aex.py applies AEX's current managed CDN baseline to Netping: five XHTTP
inbounds, six relevant outbounds, policy, logging and relevant routing rules.
Netping's port range, path and egress source identities remain local. The script
also aligns CDN SNI/HTTP Host pairs with AEX while preserving raw IPv4 addresses
and debug labels. Legacy AEX inbounds and credentialed SOCKS outbounds are excluded.
Applying a core configuration restarts Netping cores; use only with authorization.

Netping's bind-mounted Marzyar share-link exporter used spaced json.dumps(extra)
followed by urlencode, producing plus characters for spaces. Some client importers
percent-decode without form-decoding, leaving invalid JSON. fix_extra_encoding.py
uses compact JSON in both exporters and restarts only Netping. Verify extra by
percent-decoding alone and parsing JSON, not only through parse_qs (which hides
this interoperability issue by converting plus back to space).

Eight explicit debug profiles are appended to the first Germany endpoint, holding
IP/SNI/path constant. [NP:BASE] is the control; PLOW/PWIDE change padding,
U256K changes chunk ceiling, KA15 changes HTTP/2 PING interval, MUX1/MUX4 change
XMUX concurrency, and REUSE32 changes HTTP-request reuse limit. Shared Netping
inbounds accept padding 1-1000. Broader server range also changes server response
padding and is not a throughput optimization by itself.

profile_exporter.py patches URI and JSON exports to apply the explicit label
profile. profile_hosts.py publishes the hosts after the exporter is loaded.
Compact JSON encoding remains mandatory. Existing 28 hosts are preserved.
These are experimental profiles, not recommended production defaults. Test
sustained transfers, idle recovery and request overhead before selecting one.

After a shared ranked DNS refresh, run refresh_raw_ips.py in the controller to
update Netping's literal-IP addresses and displayed IP labels. It also updates
all eight debug clones using the same baseline endpoint and retains profile
parameters, SNI, HTTP Host and paths. It backs up hosts and CDN metadata first.

Host labels now use FLAG IP:443 | CODE. Exporters recognize the trailing short
code as well as historic [NP:CODE] markers. BASE is shared across identical
baseline templates; PLOW, PWIDE, U256K, KA15, MUX1, MUX4 and REUSE32 distinguish
parameter changes. The redundant debug BASE copy was removed (35 hosts total).

Current layout: all eight schemas on every endpoint, 224 exported configs.
Labels use FLAG short-central-name | CODE (for example UK flag uk2 | PWIDE).
all_schemas.py expands each BASE host while retaining IP, port, SNI and path,
then verifies all 224 exported links, including per-schema values and compact
JSON encoding. This changes host publication only; core restarts are unnecessary.
