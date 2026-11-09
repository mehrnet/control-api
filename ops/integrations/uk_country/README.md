# UK country publication

Operator request: add UK on all seven existing O3 CDN panels, immediately before
FR for both inbounds and subscription hosts. Existing names, DNS identities,
Reality keys and tunnels must remain intact. UK uses the already-verified
45.43.75.127 exit and 10.204.4.x source aliases on all six physical servers.

These are privileged **operator scripts**, executed in the controller environment,
not background jobs. They use existing authenticated adapter APIs, preserve
private before-snapshots in `/app/data/bcdn-uk-publication-20261109/`, and emit audit
events. The six production servers retain their existing registrations.

Sequence:

1. Deploy UK `bcdn_ingress` compiler support through normal blue/green promotion.
2. `cores.py`: add the UK source-bound outbound/listener to managed Marzban and
   PasarGuard cores; insert before FR. Existing inbound definitions are compared
   before mutation. Marzban's core API performs its usual connected-worker reload.
3. `native.py`: create duplicate-safe canonical and six native Kovira UK inbounds;
   copy only the existing eligible O3 source memberships through bulkAttach.
   `native_routing.py` persists UK source binding on master and managed workers.
4. `apply_pg.py`: one ID-based reconnect if UK listeners are absent, under each
   server maintenance lease. Check all country listeners for consecutive samples
   and verify existing agent runtime. An on-disk journal prevents repeated repairs.
5. `ingress.py`: add `/p/<opaque-id>/uk/` on ports 48401/2/3/4/5/6/8. Deploy only
   ingress-owned material through normal acknowledged desired-state convergence.
6. `fixtures.py`: load private monitoring subscription credentials. A bounded,
   expiring Netping canary user is the only test account created.
   `verify_paths.py`: authenticate UK and existing US paths for seven panels on
   all six servers. Temporary client containers/configs are removed in finally.
7. `dns.py`: select the first four unused unique IPs in the operator's scan file
   (copied to the private rollout directory). Create uk1–uk4.bcdn.w4r.app, plus
   four opaque CNAMEs per panel, preserving every existing record. If Sanly's zone
   returns exactly Cloudflare quota error 81045, use root-managed opaque aliases
   under bcdn.w4r.app. Persist `dns_provider=controller` and the reason explicitly.
8. `hosts.py`: requires fresh successful 84-path evidence before publishing.
   Reuse existing Bunny SNI/origins, preserve transport settings, match each panel's
   label style, and insert four UK entries immediately before its FR entries.
   Premium gets four distinct Persian names/emojis using ordinary spaces.

Read back exported monitoring subscriptions and DNS after publication. Verify
old host labels/settings are unchanged and UK precedes FR. Remove the temporary
Netping user only after all checks. Record final state in the existing preparation
manifest and audit log. Restore any automatic-update pause state if explicitly
changed; these scripts do not alter it.

Kovira's sidecar continues projecting memberships for the new native listeners.
External seller bots that explicitly enumerate source inbound IDs must also add
the new UK source ID; these scripts cannot edit independent seller-bot settings.
No panel upgrades or agent binaries are deployed by this rollout.

## Completed rollout

- Runtime compiler release: `aa0307c291e52011d2f3bea802a9a178950286a5`.
  Its full container test stage passed 954 tests before blue/green promotion.
- All 84 authenticated UK/US checks passed (seven panels on six servers).
- All seven exported subscriptions contain four UK variants immediately before
  FR. Pre-existing host labels/settings were read back unchanged; PasarGuard
  priorities and Kovira ordering are the only existing-host ordering fields changed.
- Kovira source inbound ID: **1045**, private port 48408. Existing 456 eligible
  source clients were attached. Add 1045 to external seller bots' fixed source
  inbound lists for future accounts; native worker propagation is handled by the
  existing O3 client synchronizer.
- Sanly's four UK aliases are root-managed four-hexadecimal-label CNAMEs under
  bcdn.w4r.app because its original Cloudflare zone has exhausted its quota.
- Verification evidence is stored under the private rollout root. The Netping
  canary identity and temporary fixture credentials are retired after completion.
