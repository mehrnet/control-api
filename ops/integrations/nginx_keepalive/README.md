# Managed nginx upstream connection reuse

The ingress compiler renders a named upstream for each distinct private worker
IP/port. Each pool retains up to 16 idle connections per nginx worker, permits
1,000 requests per connection and expires idle connections after 60 seconds.
Existing HTTP/1.1, cleared Connection header, unbuffered request/response bodies,
cache/retry exclusions, opaque paths and proxy timeouts remain unchanged.

Direct literal-IP proxy_pass targets are implicit upstreams. Nginx's keepalive
initialization skips implicit upstreams, even in releases where named groups
have a default keepalive cache. A version check alone does not prove reuse.

`rollout.py` applies nginx material only through the existing desired-state
reconciliation API under maintenance leases, using 41n5 as the canary. It backs
up desired state, validates the exact candidate with nginx -t, preserves all
container specifications and registrations, and verifies unchanged container
start times/PIDs plus the HTTP listener. The existing config watcher performs
a graceful nginx reload; no Xray/container restart is required.

The first canary's passive 15-second capture changed from 9,877 SYNs / 9,346 HTTP
request starts to 827 SYNs / 10,230 request starts (about 92% fewer new backend
connections per observed request). Maximum requests on a single TCP generation
increased from 2 to 97. These are different live windows, not a controlled CPU
or latency benchmark. Packet capture recorded aggregate counters only.

Evidence is retained privately under controller data nginx-keepalive-20261110/.
Do not increase request-body/send timeouts without evidence: current proxy
read/send values are 3,600s, while nginx-facing body/send defaults remain 60s.

Tests: python3 -m pytest -q tests/test_bcdn_ingress.py tests/test_material_patch.py

The CDN receiver validates named upstreams as well as literal targets, requiring
exactly one upstream server matching the expected private IP/port. Meter IDs and
kernel counters are unchanged by this presentation change.

For an image-only patch with an already-initialized, identical database schema,
`O3_INITIALIZE_SCHEMA=0` prevents replicas from rerunning Store startup DDL and
route-config archiving. The default remains initialization enabled; this option
must not be used for a fresh database or a schema-changing release. The nginx
patch image is derived from the existing aa0307c runtime and replaces only the
nginx compiler plus this opt-in application startup switch. Standard blue/green
readiness, backup and replica/worker promotion checks still apply.
