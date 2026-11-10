# Ranked CDN DNS refresh

Refresh the shared `de/fi/ch/nl/fr/us/uk{1..4}.bcdn.w4r.app` A records from
`~/Code/bunnycdn/IPS.MCI.txt`. The first 28 distinct IPv4 addresses are the
complete candidate set. Existing assignments still in that set stay in place;
replace the other slots using ranked unused candidates. Country names describe
origin routing, not the CDN IP geolocation.

Run inside the current production controller environment:

```
python run.py /private/path/IPS.MCI.txt --count 28
python run.py /private/path/IPS.MCI.txt --count 28 --apply
```

The default command is read-only. Apply privately backs up the zone and
`bcdn_public_hosts`, checks for concurrent changes, patches only selected record
contents in one provider batch, reads every target back, and verifies other
zone records were unchanged. It then updates cached IP metadata for central
variants and per-panel aliases. Customer CNAMEs, SNI, HTTP host, paths, labels,
cores and worker containers remain unchanged. DNS TTL is preserved.

Before/after evidence and the source-file digest live under controller data
`bcdn-dns-refresh-<UTC timestamp>/`; a root audit event records the changes.
If interrupted after DNS mutation, inspect evidence and current DNS before
rerunning; a repeat plans from the live provider state and repairs cached IPs.
Provider propagation and client DNS caches can lag the successful API read-back.

The November 9, 2026 refresh selected 28 candidates: 15 current assignments were
retained and 13 changed. This supersedes the historic top-24 allocation in
`ops/config/egress/README.md`.

Validation: `python3 -m unittest discover -s ops/integrations/cdn_dns_refresh`.

The operator-selected November 10 six-IP pool uses six addresses across the 28
central records. `six_ip_pool.py` applies that pool and updates Netping's raw-IP
hosts by stable short record name, not old IP (which is shared by multiple slots).
It verifies all 224 exported debug links and saves private before/plan evidence.
The ranked unique allocation command is a separate operation and will replace
this pool if deliberately applied.
