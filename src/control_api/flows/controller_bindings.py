from __future__ import annotations

from .compute_operations import ComputeFlowServices, register_compute_operations
from .dns_operations import DNSFlowServices, register_dns_operations
from .executor import OperationRegistry
from .maintenance_operations import (
    MaintenanceFlowServices,
    register_maintenance_operations,
)
from .notification_operations import (
    NotificationFlowServices,
    register_notification_operations,
)
from .operation_operations import OperationFlowServices, register_operation_operations
from .panel_operations import PanelFlowServices, register_panel_operations
from .radar_operations import RadarFlowServices, register_radar_operations
from .routing_operations import RoutingFlowServices, register_routing_operations
from .server_operations import ServerFlowServices, register_server_operations
from .scope_operations import ScopeFlowServices, register_scope_operations


def register_controller_operations(
    registry: OperationRegistry,
    *,
    panels: PanelFlowServices,
    maintenance: MaintenanceFlowServices,
    dns: DNSFlowServices,
    servers: ServerFlowServices,
    scopes: ScopeFlowServices,
    routing: RoutingFlowServices,
    compute: ComputeFlowServices,
    notifications: NotificationFlowServices,
    radar: RadarFlowServices,
    operations: OperationFlowServices | None = None,
) -> None:
    """Compose controller-backed operations into the generic Flow engine.

    Keep this module deliberately small. Domain-specific bindings belong in
    separate operation modules so this composition boundary cannot become a
    second controller monolith while ``o3_controller.app`` is dismantled.
    """

    register_panel_operations(registry, panels=panels)
    register_maintenance_operations(registry, services=maintenance)
    register_dns_operations(registry, services=dns)
    register_server_operations(registry, services=servers)
    register_scope_operations(registry, services=scopes)
    register_routing_operations(registry, services=routing)
    register_compute_operations(registry, services=compute)
    register_notification_operations(registry, services=notifications)
    register_radar_operations(registry, services=radar)
    if operations is not None:
        register_operation_operations(registry, services=operations)


__all__ = [
    "ComputeFlowServices",
    "DNSFlowServices",
    "MaintenanceFlowServices",
    "NotificationFlowServices",
    "OperationFlowServices",
    "PanelFlowServices",
    "RadarFlowServices",
    "RoutingFlowServices",
    "ServerFlowServices",
    "ScopeFlowServices",
    "register_controller_operations",
]
