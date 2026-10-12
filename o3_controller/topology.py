from __future__ import annotations

from typing import Final


CLUSTER_PORT_DIGITS: Final[dict[str, int]] = {
    "A": 1,
    "B": 2,
    "C": 3,
    "D": 4,
    "E": 5,
}
DEFAULT_CLUSTER_PRIORITIES: Final[dict[str, int]] = {
    "C": 1,
    "A": 2,
    "B": 3,
    "D": 4,
    "E": 5,
}
DEFAULT_CELL_ID: Final[str] = "cell-1"
DEFAULT_CLUSTER_ID: Final[str] = "C"


def customer_port(cluster: str, peer: int, panel_slot: int, inbound: int) -> int:
    cluster_id = str(cluster).strip().upper()
    if cluster_id not in CLUSTER_PORT_DIGITS:
        raise ValueError(f"unknown O3 cluster: {cluster}")
    if not 0 <= int(peer) <= 9:
        raise ValueError("peer must be between 0 and 9")
    if not 0 <= int(panel_slot) <= 9:
        raise ValueError("panel slot must be between 0 and 9")
    if not 0 <= int(inbound) <= 99:
        raise ValueError("inbound must be between 0 and 99")
    return (
        CLUSTER_PORT_DIGITS[cluster_id] * 10000
        + int(peer) * 1000
        + int(panel_slot) * 100
        + int(inbound)
    )


def cluster_for_port(port: int) -> str:
    digit = int(port) // 10000
    try:
        return next(key for key, value in CLUSTER_PORT_DIGITS.items() if value == digit)
    except StopIteration as exc:
        raise ValueError(f"port is outside O3 customer clusters: {port}") from exc
