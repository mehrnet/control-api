# O³ port and capacity layout

O³ uses **Cell** for one repeatable infrastructure and failure domain. “Zone”
continues to mean one managed agent/server in the existing API and UI.

Each Cell contains five customer clusters, each with ten permanent panel slots:

| Cluster | Customer ports | Default allocation priority |
| --- | --- | --- |
| A | 10000–19999 | 2 |
| B | 20000–29999 | 3 |
| C | 30000–39999 | 1 |
| D | 40000–49999 | 4 |
| E | 50000–59999 | 5 |

The customer port is `CPPII`: cluster digit, peer digit, panel slot, and
two-digit inbound ID. Existing production panels remain in Cell 1 / Cluster C,
so every live `3xxxx` endpoint is unchanged. New panels consume the first free
slot by the Cell's configurable cluster priority; occupied slots are never
shifted.

Ports `60000–62999` are per-server container management mappings. `63002` is
reserved for O³ Bedrock and `63003` for the O³ agent. Cells may reuse the same
port layout because each Cell has an independent server/IP pool.
