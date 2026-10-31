# Hourly shared-panel backups

Deploy this directory together with `ops/scripts/run_panel_backup.py`, then run
`sudo bash ops/deploy/panel-backups/install.sh` on the panel master.

Every hour, in **Asia/Tehran** time:

| Minute | Existing panel backup helper |
| --- | --- |
| 05 | AEX |
| 10 | Fardad |
| 15 | N9NE |
| 20 | Premium |
| 25 | Aedark tunnel |
| 30 | Sanly |
| 35 | Sanly Iramyusho |
| 40 | Kovira |

Netping has no existing backup helper/schedule in this deployment; this migration
does not invent a destination or send its database to another customer's bot.
Controller/OS backups and weekly recovery drills retain their existing schedules.

The runner wraps the existing snapshot/archive/Telegram helpers. It preserves their
recipients, credentials, snapshot methods, archive validation and retention. One
shared flock covers backup creation and delivery across all panel instances,
including a draining old unified run. A per-panel admission record survives
restarts and permits at most one attempt in each Tehran calendar hour, including
failed/ambiguous delivery attempts. Long backups defer other panels; if the total
work exceeds an hour, hourly completion cannot be guaranteed. Failures/timeouts
remain visible through systemd and the per-panel state file.

Timers do not catch up missed slots at boot or add random delays. Normal runs are
staggered five minutes apart; queued jobs wait for the shared lock for up to 50
minutes. Each helper is bounded to 30 minutes with a 30-second kill grace. The
service deadline includes both lock waiting and execution. Backups share a
low-priority slice, with 2 MB/s read and 1 MB/s write limits for `/dev/sda` on this
specific host. Confirm/change that block device when deploying elsewhere.

The installer disables legacy unified/Fardad timers, retains the old configuration
under `/root/panel-backup-schedule-*`, and turns legacy entrypoints into guarded
admissions. It does not stop active backups or panel containers. Current-hour
cutover guards prevent the new schedule from producing extra copies while the
old run finishes; first normal admissions happen in the following hour.

Check `systemctl list-timers 'panel-backup-*'`, `journalctl -u panel-backup@PANEL`,
and `/var/lib/mehrcontrol/panel-backups/PANEL.json`. `run-panel-backup PANEL --check`
validates helper availability without creating or sending a backup. Explicit
manual runs use the same global lock and hourly admission guard.

For rollback, disable `panel-backup-*.timer`, let active jobs drain, then restore
the saved legacy files and remove the Fardad `hourly-admission.conf` drop-in.
Run `systemctl daemon-reload` before enabling the desired legacy timer. Do not run
legacy and new backup executors concurrently outside the shared admission path.
