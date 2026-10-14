# O3 cellular reachability reporter

This binary is the production cellular reachability reporter. It fetches the
same controller contract as the original Python reporter, checks network and
zone health, fetches monitored subscriptions, runs their supported configs
through one embedded Xray runtime, and submits the same report contract to
`/api/v1/reachability/report`.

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

The wrapper resolves every unique edge and target hostname once per run,
pins only the network destination while preserving SNI/Host fields, gives both
runners the same ordered configuration snapshot, performs one warm-up plus
three measured requests, reports the fastest warm sample, and enforces a
15-second quiet period between them.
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
