# Embedded Xray probe experiment

This runner is intentionally local-only. It accepts a private, short-lived
JSON document prepared by `scripts/compare_xray_probers.py`, starts Xray in the
same Go process, probes at most five configurations concurrently, and writes a
framed JSON result to standard output.

The wrapper resolves every unique edge and target hostname once per run,
pins only the network destination while preserving SNI/Host fields, gives both
runners the same ordered configuration snapshot, performs one warm-up plus
three measured requests, and enforces a 15-second quiet period between them.
It also records process-tree RSS and CPU usage for both implementations.

It has no O3 API client and cannot submit probe reports or mutate production
state. The comparison wrapper removes the private input immediately and stores
only redacted endpoint and latency results under `.probe-comparisons/`.

Build and compare:

```sh
cd tools/xray-probe-go
go build -o o3-xray-probe-go .
cd ../..
python3 scripts/compare_xray_probers.py --order go-first
python3 scripts/compare_xray_probers.py --order python-first
```
