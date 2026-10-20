from o3_controller.client import PanelClient, XUIClient
from o3_controller.panel_protocols import (
    ExternalPanelResources, InventoryPanel, ManagedPanelResources,
    missing_capabilities,
)


def test_concrete_panel_clients_keep_inventory_contract():
    assert not missing_capabilities(PanelClient, InventoryPanel)
    assert not missing_capabilities(XUIClient, InventoryPanel)


def test_managed_and_external_adapter_capabilities_are_explicit():
    assert not missing_capabilities(PanelClient, ManagedPanelResources)
    assert not missing_capabilities(XUIClient, ExternalPanelResources)
