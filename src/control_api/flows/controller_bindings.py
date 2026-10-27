from __future__ import annotations

from .executor import OperationRegistry
from .panel_operations import PanelFlowServices, register_panel_operations


def register_controller_operations(
    registry: OperationRegistry,
    *,
    panels: PanelFlowServices,
) -> None:
    """Compose controller-backed operations into the generic Flow engine.

    Keep this module deliberately small. Domain-specific bindings belong in
    separate operation modules so this composition boundary cannot become a
    second controller monolith while ``o3_controller.app`` is dismantled.
    """

    register_panel_operations(registry, panels=panels)


__all__ = ["PanelFlowServices", "register_controller_operations"]
