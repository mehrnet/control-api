# Preserved O3 DNS cleanup, 2026-11-09

Operator authorized deletion of historical fallback DNS aliases to reclaim
Cloudflare record capacity and restore Sanly's UK hosts to its own domain.

Run inside the controller, with existing `uk-country-tools/common.py` available.
`plan.py` reads current panel hosts (including disabled hosts), core configuration,
managed-host snapshots, routing assignments and country publication metadata.
Only unreferenced CNAMEs pointing at O3-controlled destinations with historical
snapshot/audit evidence qualify. Shared `.o3.w4r.app` route infrastructure is
excluded. Unknown/unrelated records and DNS targets still referenced are kept.

All available zones on the existing panel DNS connections are inspected because
renamed domains may retain earlier aliases. Credentials are never exported.
Complete before-snapshots and an explicit plan are saved privately under
`/app/data/o3-dns-cleanup-20261109/`; `apply.py` checks exact record ID/name/target
before deletion, checks DNS dependencies, and confirms retained records' identity,
TTL and proxy state are unchanged. Operations are audited. No panel inbounds,
listeners, transport settings, routing assignments, or tunnel hosts are edited.

`restore_sanly.py` creates four new four-character CNAMEs in the existing customer
zone, verifies Cloudflare read-back, updates only UK host addresses by immutable
host ID, then verifies exported subscription inclusion. `finish.py` compares all
seven live panels to their pre-cleanup host snapshots (Sanly by ID, accounting for
API tie-order changes), then removes the four temporary root-zone CNAMEs using
exact prior IDs and targets. Metadata switches from the controller DNS provider
back to the customer's provider. Existing labels/priorities remain intact.

Completed deletions:

| Zone | Preserved fallback aliases removed | Remaining after cleanup |
|---|---:|---:|
| noirex.ir | 42 | 158 (162 after restoring Sanly UK) |
| gofuc7f.ir | 16 | 100 |
| velqixa.ir | 6 | 113 |
| zavqeron.ir | 3 | 69 |
| kovira.tr | 20 | 59 |

Sanly UK: `3835.noirex.ir`, `b630.noirex.ir`, `08e4.noirex.ir`,
`292b.noirex.ir`. The former `76b0`, `1d9a`, `3192`, `88ec` root-zone aliases
are retired after subscription validation. All four shared uk1–uk4 CDN A records
are retained. Backups allow explicit restoration of deleted historical aliases,
but old subscriptions using retired fallbacks are intentionally no longer valid.

## Expanded all-domain sweep

`full_plan.py` extends coverage to all **nine panels**, including Aedark tunnel
and Sanly Iramyusho, and all **72 DNS zones** visible through their existing
provider connections. It protects panel/core configuration, managed DNS snapshots,
current routing/publication settings, panel endpoints, agent/server metadata and
cross-zone CNAME/MX/NS dependencies. Exact prior O3 record identities provide
ownership evidence. Active and disabled-but-still-configured host names are
retained; disabling a subscription host does not authorize breaking its endpoint.

`full_apply.py` requires a fresh plan, revalidates all panel host configuration
and DNS dependencies across every zone before deletion, and checks remaining
records' name/type/value/TTL/proxy state afterwards. Before-images, the retained
record reasons and results live under controller-private directory
`o3-dns-full-sweep-20261109/`. No customer host or inbound is changed.

The expanded pass found seven additional unused shared CNAME aliases:
route1, route2, route3, route4, route6, route8 and route9 under o3.w4r.app.
The remaining route5/route7 aliases still have DNS or live configuration
dependencies and are retained. This supersedes the earlier blanket exclusion
of shared route aliases with a stricter all-zone dependency check.
