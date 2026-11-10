# Explicit managed XHTTP baseline

Operator rollout: 1 MB upload ceiling, legacy concurrent-post value 100,
30 ms minimum upload interval, padding 50-250, noGRPCHeader false, XMUX
HTTP/2 keepalive 25 seconds. Preserve paths, modes, hosts and upload methods.
Only managed CDN inbounds are in scope. Netping experimental profiles and
Premium tunnel inbounds remain separate. The legacy concurrent-post field
is ignored by deployed Xray and does not enforce concurrency.

apply_panels.py backs up templates before updating Marzban/PasarGuard.
Native tools update only stream_settings columns, preserving clients.
They are operator rollout scripts requiring controller/master environments,
not unattended scheduler jobs. Do not rerun a core write after an HTTP timeout
without reading current state. Runtime reconnect timeouts require health checks.
