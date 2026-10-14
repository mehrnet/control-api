# O3 cellular reachability reporter

This binary is the production cellular reachability reporter. It fetches the
same controller contract as the original Python reporter, checks network and
zone health, fetches monitored subscriptions, runs their supported configs
through isolated embedded Xray runtimes, and submits the same report contract to
`/api/v1/reachability/report`.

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

Useful validation options are `--no-post`, `--output PATH`, `--workers 1-5`,
`--root URL`, `--cache PATH`, and `--state PATH`. The default cache and state
paths are contract-compatible with the Python reporter, allowing an atomic
service cutover without forcing an extra Xray cycle.

The legacy benchmark mode remains available. It accepts a private,
short-lived JSON document prepared by `scripts/compare_xray_probers.py`, starts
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
cd tools/xray-probe-go
go build -o o3-xray-probe-go .
cd ../..
python3 scripts/compare_xray_probers.py --order go-first
python3 scripts/compare_xray_probers.py --order python-first
```
