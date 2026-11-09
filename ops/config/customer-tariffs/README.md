# November 10 one-time tariff schedule

At **2026-11-10 00:00 Asia/Tehran = 2026-11-09 20:30 UTC**, O3 usage
changes from $1.25 to $1.75 per decimal TB (1,000 GB = 10^12 bytes).

`customer_usage_billing.scheduled_change` is the durable schedule. The normal
minute reconciliation timer applies it even if the one-time timer is missed.
The persistent one-time timer also requests a cycle at the specified instant.
Neither scheduling nor deploying the code reprices historical usage.

Each panel's first due reconciliation freezes its old-rate lifetime byte and
charge baseline in `customer_tariff_boundaries`, excluding post-cutoff canonical
edge-accounted 5-minute buckets. Total and bucket bytes are read in one database
snapshot. Later charges use old baseline dollars plus new incremental dollars;
retry, concurrency, and microdollar rounding retain existing ledger semantics.
After initialization the durable baseline survives rollup retention. Existing
bonus-first/cash-debt behavior and per-panel shared wallets remain unchanged.

The boundary follows the existing collection-time metering buckets, not exact
per-packet timestamps. A collection interval crossing midnight belongs to its
collection bucket. Future retroactive pre-cutoff usage imports require explicit
financial reconciliation against the saved boundary; never overwrite it.

Host launcher `ops/scripts/reconcile_customer_usage_host.py` resolves the active
blue/green slot on every run and copies the two committed billing modules from
`/opt/o3-controller/customer-tariffs/` into a process-local package overlay. No
panel, agent, Xray or application service restart is needed. This preserves the
billing patch across slot replacement until it is included in the base image.

Schedule command (controller environment):
```
python schedule_customer_tariff.py --effective-at 2026-11-10T00:00:00+03:30 --rate 1.75
```

Verification: scheduled policy read-back, successful old-rate reconciliation,
no boundary rows before the effective time, and both timers armed. Automated
coverage is in `tests/test_customer_tariffs.py` and `tests/test_customer_balances.py`.
