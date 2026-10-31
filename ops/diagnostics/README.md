# Temporary host evidence

Install the Python collector in /usr/local/sbin and the unit in /etc/systemd/system.
Create /var/log/host-evidence mode 0700, reload systemd, and start the unit.
The service is intentionally not enabled at boot. It stops after 24 hours.
Logs rotate at 4 MiB with three retained files (16 MiB total).
Samples every 5 seconds include CPU steal/wait, disk latency/queue/discards,
pressure and top process I/O with container cgroups. Every 15 seconds capture
memory/swap counters and database wait metadata; every minute map containers
and backup jobs. SQL text, parameters, process arguments and credentials are excluded.
Disk completion latency is an interval aggregate, not individual request latency.
Stop with systemctl stop host-evidence.service. Read samples.jsonl as JSON lines.
