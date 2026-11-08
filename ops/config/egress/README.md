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
No panel template has been changed to select these source addresses yet.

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
The `/p/.../us|fr|nl` dispatcher and country-specific panel inbounds are a later
step and have not been deployed by this rollout.
