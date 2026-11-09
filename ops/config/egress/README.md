# Opt-in country egress

`manage_o3_ipip.py` installs kernel IPv4 tunnels, narrowly scoped forwarding,
source NAT, and isolated policy-routing tables. It never changes the main default
route. No customer inbound or Xray routing is selected by this installer.

Install the script as `/usr/local/lib/o3-egress/manage_o3_ipip.py`, the supplied
systemd units under `/etc/systemd/system/`, and a root-readable configuration at
`/etc/o3-egress/ipip.json`. Validate firewall syntax before network mutations.
Use a ten-minute rollback timer during rollout; cancel only after TCP, UDP,
MTU, public exit address, and existing service checks pass. `ExecStopPost` cleans
up failed starts too. Script invocations share a file lock.

## Configuration

Physical example (replace public addresses):

```json
{"role":"physical","public_ipv4":"192.0.2.10","tunnels":[
  {"name":"o3-nl","remote_ipv4":"198.51.100.10","local_inner":"10.203.3.1",
   "remote_inner":"10.203.3.2","mtu":1480,"table":4103,"mark":4063235}
]}
```

Exit example:

```json
{"role":"exit","public_ipv4":"198.51.100.10","external_interface":"eth0","tunnels":[
  {"name":"o3-nl-1","remote_ipv4":"192.0.2.10","local_inner":"10.203.3.2",
   "remote_inner":"10.203.3.1","mtu":1480}
]}
```

Add `"encap_port":18403` and use MTU 1472 on both peers for kernel FOU
(IPIP over UDP) when plain IPIP is unavailable. The reserved listener must not
already belong to another service. Only configured peer addresses are accepted;
exit forwarding blocks private, shared, benchmark, multicast and reserved ranges.
The tunnels deliberately have no cryptographic authentication or encryption.

Tables 4101/4102/4103 and marks 0x3e0001/2/3 are reserved for US/FR/NL.
Each link uses a distinct /30 within 10.203.0.0/16. Do not assign overlapping links.

## Container integration

Socket marks do not survive the tested container network boundary. Instead,
container Xray outbounds can explicitly set `sendThrough` to a private /32:

| Container | NL source |
|---|---|
| o3-p1-aex | 10.204.3.1 |
| o3-p2-fardad-c1 | 10.204.3.2 |
| o3-p3-n9ne-c1 | 10.204.3.3 |
| o3-p4-netping | 10.204.3.4 |
| o3-p5-premium | 10.204.3.5 |
| o3-p5-premium-rtunnel | 10.204.3.6 |
| o3-p6-sanly-c62 | 10.204.3.7 |
| o3-p8-kovira-xui | 10.204.3.8 |

The script adds these addresses to container loopback and installs explicit
return routes via their managed Docker addresses. A 30-second timer refreshes
these after container replacement; selecting these outbounds before refresh
fails instead of silently using direct egress. This is operational scaffolding;
it still needs integration with agent container lifecycle and desired state.
Country-specific panel templates now select these addresses; existing direct
inbounds retain their original routing.

Stopping the service removes interfaces, aliases, return routes and its firewall
table. Source/mark policy rules and an unreachable fallback remain intentionally,
so previously selected egress cannot fall back to direct routing. A complete
uninstall must separately remove its reserved rules and routing tables.

## Verified rollout, 2026-11-08

NL exit: 5.8.32.19. Plain IPIP works from 2.28.12.136, 2.31.72.43,
62.238.126.35 and 89.167.44.187. Plain IPIP packets from 195.15.254.25 and
83.228.229.237 were not observed at NL; FOU on UDP 18403 works for both.
Container HTTPS and UDP DNS both verified through NL on all six physical servers.
Short 16 MiB downloads measured 287–681 Mbps on the four Hetzner paths; these are
burst measurements, not sustained capacity guarantees. The Swiss FOU paths
measured 184 and 300 Mbps in the same short download test. A stop/start canary
confirmed selected traffic fails closed and the main default route stays unchanged.

US 136.148.77.191 and FR 88.218.196.245 are configured as minimal kernel-only
exit hosts. They do not need Docker, Xray or iptables installed. Geolocation checks
returned US and FR respectively. All six physical servers have `o3-us`, `o3-fr`
and `o3-nl`; use source ranges 10.204.1.x, 10.204.2.x and 10.204.3.x respectively,
with the same container index from the table above. Physical configurations contain
all three tunnels together; never overwrite them with a single-country document.

All 96 new container/country checks passed (8 containers × 6 servers × 2 countries),
including HTTPS public exit identity and UDP DNS; full-size MTU probes passed on
every US/FR link. Short canary download measurements: US 98 Mbps single-flow and
187 Mbps across four flows; FR 289 Mbps single-flow and 421 Mbps across four flows.
These are burst tests, not sustained capacity guarantees. Services are persistent,
rollout rollback timers were cancelled after verification, and test listeners removed.
Country ingress and public subscription hosts are deployed as described below.

## Country paths, 2026-11-08

The controller now accepts `/p/<opaque-panel-id>/us/`, `/fr/` and `/nl/`.
Each maps to a separate panel-owned `bcdn-us`, `bcdn-fr` or `bcdn-nl` listener
and a source-bound IPv4 freedom outbound. The existing direct prefix is retained.
Public country hosts were subsequently published as documented below; automatic
subscription-version updates remain paused.

| Panel | Opaque ID | US / FR / NL private listener ports |
|---|---|---|
| AEX | u2qvbj | 48101 / 48201 / 48301 |
| Premium | yh5ihd | 48105 / 48205 / 48305 |
| Netping | l03swy | 48104 / 48204 / 48304 |
| Fardad | f74q3c | 48102 / 48202 / 48302 |
| N9NE | ga8yqh | 48103 / 48203 / 48303 |
| Sanly | kqt1kt | 48106 / 48206 / 48306 |
| Kovira | ztxjb0 | 48108 / 48208 / 48308 |

Initial private validation passed 90 path checks: five panels × three countries × six
physical servers. Detailed private results and pre-change backups are retained
on the controller under `data/bcdn-country-rollout-20261108/`; the durable
`bcdn_country_rollout` setting and audit events describe readiness.

AEX and Premium were subsequently enabled after the operator explicitly accepted
automatic Xray restarts/disconnects following core updates. Existing inbound, node
address and node settings were preserved; only the country definitions were added.
All seven panels now publish four variants for each of six locations (24 per panel).

Apply nginx changes with `reconcile_zone(..., register_nodes=False,
material_containers=('o3-bcdn-ingress',))`, under the server maintenance lease.
This updates acknowledged desired material while preserving existing container
specifications, public routes, registration files and plan ownership. Merely
editing/reloading nginx is insufficient: agent convergence restores its desired
material. A full rebuild may contain unrelated inventory changes and must not be
used as an ingress-only deployment shortcut.

## Published MCI top-24 allocation

The first 24 unique addresses in `~/Code/bunnycdn/IPS.MCI.txt` back exactly 24
shared, unproxied A records. The existing DE/FI/CH assignments already belonged
to this set and were retained. New per-panel addresses remain four-character
hexadecimal CNAMEs. Each panel exports 24 distinct addresses; NL/FR/US use their
dedicated country paths and distribute entry origins across the six physical
servers. Existing automatic subscription-version updates remain paused.

| Shared records | IPv4 addresses in variant order (1–4) |
|---|---|
| de1–de4.bcdn.w4r.app | 79.127.216.66, 144.76.236.44, 88.198.57.50, 185.131.64.122 |
| fi1–fi4.bcdn.w4r.app | 138.199.36.10, 138.199.36.11, 144.76.65.213, 178.63.2.112 |
| ch1–ch4.bcdn.w4r.app | 5.9.99.73, 185.229.190.147, 78.46.69.199, 207.211.214.145 |
| nl1–nl4.bcdn.w4r.app | 78.46.92.118, 185.131.64.123, 185.131.64.125, 84.17.46.49 |
| fr1–fr4.bcdn.w4r.app | 172.255.253.140, 79.127.165.49, 88.99.95.221, 84.17.59.119 |
| us1–us4.bcdn.w4r.app | 79.127.204.113, 185.152.64.17, 79.127.237.104, 143.244.38.134 |

Cloudflare and exported subscriptions were read back: 24 unique shared A records
and 168 matching customer CNAME/host configurations across seven panels. Private
backups and verification records are under controller data directory
`bcdn-country-publication-20261108/`.

All 126 country path checks were verified across seven panels and six physical
servers. The first pass had 125 successes and one AEX/NL timeout on the Swiss
6lmz server; that exact path passed its targeted recheck. Initial and retry
results are retained separately. Temporary validation users were removed.

## UK outbound preparation, 2026-11-09

UK exit `45.43.75.127` uses kernel FOU/IPIP on UDP 18403, restricted to the
six configured physical peers. It has no Docker or Xray requirement. Table 4104,
mark `0x3e0004`, tunnel range `10.203.4.0/24`, and container source addresses
`10.204.4.1`–`10.204.4.8` are reserved for UK, using the same container indices
as NL/FR/US. MTU is 1472. Existing tunnel subnets and main routes are retained.

`ops/scripts/prepare_uk_egress.py --apply` records a preparation manifest in
`bcdn_uk_preparation`; this does not enable customer traffic. It stages
`bcdn-uk`, `/p/<opaque-panel-id>/uk/`, private listeners 48401/2/3/4/5/6/8,
and four host variants per panel, with UK immediately **after US** for both
inbound and host ordering. No names, hosts, DNS records or subscription versions
are changed by preparation. UK path/compiler support, panel-owned Xray listeners,
authenticated path checks, and four new unique CDN IPs still precede publication.

On rollout, the installer backs up `/etc/o3-egress/ipip.json` as
`ipip.before-uk.json`. An additive `up` under the server maintenance lease avoids
stopping the existing country tunnels or restarting containers. Ten-minute
`o3-uk-rollback.timer` units are cancelled only after TCP exit identity, UDP DNS,
MTU and existing-country continuity checks. The UK exit's rollback stops only
its new egress service. Retain the on-host backups for manual rollback.

Verification completed: all 48 managed container namespaces passed HTTPS public
exit checks (`45.43.75.127`) and UDP DNS through UK. All six full-MTU tunnel
checks and 18 existing US/FR/NL tunnel continuity probes passed. These are network
namespace checks, not authenticated UK Xray inbound tests: the latter are not yet
published. Verified preparation/audit evidence is retained under controller data
`bcdn-uk-preparation-20261109/status.json`. Services are enabled persistently and
all seven rollout timers were cancelled after checks.


## UK publication update, 2026-11-09

The later operator instruction supersedes the prepared after-US ordering: UK
inbounds and four UK hosts are inserted immediately **before FR**. Private UK
listeners use 48401/2/3/4/5/6/8, with source-bound UK outbounds on all six servers.
Bunny SNI/origins are reused; no new Bunny zone is required. Shared UK DNS:

| Record | Ranked, previously unused MCI IPv4 |
|---|---|
| uk1.bcdn.w4r.app | 79.127.165.50 |
| uk2.bcdn.w4r.app | 79.127.165.51 |
| uk3.bcdn.w4r.app | 185.24.11.19 |
| uk4.bcdn.w4r.app | 79.127.165.47 |

Customer aliases remain four-character hexadecimal CNAMEs. Sanly's own zone
reached Cloudflare's record quota (81045); its UK aliases use the root-managed
`bcdn.w4r.app` zone instead, retaining every existing customer DNS record. The
publication metadata records this provider override explicitly. All other panels
retain their existing customer domains. Existing labels and transport settings
are compared with private pre-publication snapshots. Rollout scripts and the
authenticated-path publication gate live in `ops/integrations/uk_country/`.

The later DNS cleanup on 2026-11-09 supersedes the Sanly quota fallback above:
42 unreferenced historical O3 aliases were removed from noirex.ir, freeing room
for Sanly UK CNAMEs `3835`, `b630`, `08e4`, `292b` under that customer domain.
The temporary root-zone aliases were retired after subscription verification.
See `ops/integrations/dns_cleanup/` for backed-up deletion and restoration steps.
