# O3 cellular reachability reporter

This binary is the production cellular reachability reporter. It fetches the
same controller contract as the original Python reporter, checks independent
vantage-health controls, fetches monitored subscriptions, runs their supported
configs through isolated embedded Xray runtimes, and submits the same report
contract to `/api/v1/reachability/report`.

Iranian vantages never SSH, ping, open the agent port, or issue raw TCP probes
to O3 edge and candidate addresses. Active paths are measured through their
real subscription configurations. Candidate paths clone a control that passed
in the same cycle and replace only Xray's network destination address; SNI,
HTTP Host, credentials, protocol, transport, security, and port are preserved.
Promotion requires three sequential passing rounds from both configured Iranian
vantages and starts in controller dry-run mode. DNS/web/ICMP controls aimed at
unrelated Iranian and global services remain enabled to establish whether the
vantage itself is healthy.

The primary delay follows v2rayNG's native `MeasureOutboundDelay` behavior: it
uses `https://www.gstatic.com/generate_204` by default, lets Xray resolve the
configured edge normally, sends two requests, consumes each complete response,
and reports the lower duration. Connection reuse is not required. Production
uses three concurrent per-configuration workers (hard-capped at four).

O3's earlier reused-connection metric remains available independently as
`warm_min_ttfb_ms`; `native_delay_ms` is the explicit native-compatible value,
and `warm_ttfb_ms` remains a compatibility alias for it while older controller
and UI consumers are upgraded.

The `report` command provides the production mode:

```sh
go build -trimpath -ldflags='-s -w' -o o3-cellular-probe .
./o3-cellular-probe report
```

Each deployed vantage uses a controller-issued identity. Keep the secret in a
root-only environment file and pass neither credential on the process command
line:

```sh
O3_VANTAGE_ID=m15
O3_PROBE_SECRET=controller-issued-secret
```

The reporter sends `Authorization: Bearer <id>:<secret>` for both configuration
fetches and reports. A credential can submit only its own `vantage_id`. The
controller accepts the legacy unauthenticated reporter only while no explicit
vantage identities exist, which provides a bounded first-enrollment migration.

OpenWrt uses the same static binary with one worker. The procd unit and runner
templates are `ops/deploy/o3-cellular-probe.openwrt.init` and
`ops/deploy/o3-cellular-probe.openwrt.runner`; persistent cache/state live under
`/var/lib/o3-probe`, while `/etc/o3-cellular-probe.env` is mode `0600`.

Useful validation options are `--no-post`, `--output PATH`, `--workers 1-5`,
`--root URL`, `--cache PATH`, and `--state PATH`. The default cache and state
paths are contract-compatible with the Python reporter, allowing an atomic
service cutover without forcing an extra Xray cycle.

The legacy benchmark mode remains available. It accepts a private,
short-lived JSON document prepared by `ops/scripts/compare_xray_probers.py`, starts
Xray in the same Go process, and writes a framed JSON result to standard
output.

The comparison wrapper gives both runners the same ordered configuration
snapshot and enforces a 15-second quiet period between them. The production Go
reporter does not pin DNS results or share an Xray core across configurations.
It also records process-tree RSS and CPU usage for both implementations.

The comparison wrapper removes the private input immediately and stores only
redacted endpoint and latency results under `.probe-comparisons/`.

Build and compare:

```sh
cd ops/tools/xray-probe-go
go build -o o3-xray-probe-go .
cd ../..
python3 ops/scripts/compare_xray_probers.py --order go-first
python3 ops/scripts/compare_xray_probers.py --order python-first
```
