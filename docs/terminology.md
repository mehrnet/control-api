# O3 topology terminology

O3 is an accessibility layer. Panels and applications are connected services;
they are not O3 and should not be described as O3 nodes.

## Product terms

- **Edge**: an O3 server accepting customer traffic on a stable public
  hostname and port.
- **Local route**: edge to a workload/container on the same machine.
- **Peer route**: edge to another O3 agent, which may terminate locally or
  continue along a later path.
- **External route**: edge to an origin outside the O3 agent fleet.
- **Backend**: the next workload, peer, or external origin selected by a route.
- **Origin service**: a connected Marzban, PasarGuard, Marzyar, 3x-ui, or other
  service that owns users, subscriptions, and application semantics.
- **Agent**: the management and data-plane software installed on an O3 server.
- **Cell**: an independently scalable fleet and port-allocation domain.
- **Cluster**: one customer inbound port range inside a cell.

## Compatibility terms

The database and agent protocol currently retain `zone`, `physical`,
`relay_zone`, and `physical_zone` so existing plans and agents remain valid.
API route assignments additionally expose:

- `edge_zone`: compatibility alias of `relay_zone`;
- `backend_zone`: compatibility alias of `physical_zone`;
- `edge_mode`: `local`, `peer`, or `external`.

The UI must use product terms. Compatibility names are implementation details
and can be migrated separately without changing customer endpoints or stored
routing plans.
