"""Stable structural contracts between orchestration and panel adapters.

The controller historically depended on concrete Marzban/PasarGuard/3x-ui
classes.  These protocols keep orchestration code tied to capabilities instead
of implementations and give new adapters a small conformance target.
"""
from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class InventoryPanel(Protocol):
    def scan(self) -> dict[str, Any]: ...
    def fingerprint(self) -> str: ...


@runtime_checkable
class ManagedPanelResources(InventoryPanel, Protocol):
    def get(self, path: str) -> Any: ...
    def request_json(self, path: str, *, method: str = "GET",
                     value: Any = None) -> Any: ...
    def read_hosts(self, host_ids: list[str]) -> dict[str, dict[str, Any]]: ...
    def bulk_update_hosts(self, hosts: dict[str, dict[str, Any]]) -> Any: ...


@runtime_checkable
class ExternalPanelResources(InventoryPanel, Protocol):
    def audit_native_inbound_clients(self) -> dict[str, Any]: ...


@runtime_checkable
class ResourceProjection(Protocol):
    def list_resource(self, resource: str, query: dict[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class BatchMutation(Protocol):
    def batch_action(self, resource: str, action: str, ids: list[Any],
                     params: dict[str, Any] | None = None) -> dict[str, Any]: ...


def missing_capabilities(adapter: Any, required: type[Protocol]) -> list[str]:
    """Return missing public protocol members for diagnostics and tests."""
    names = {
        name for name, value in required.__dict__.items()
        if callable(value) and not name.startswith("_")
    }
    return sorted(name for name in names if not callable(getattr(adapter, name, None)))
