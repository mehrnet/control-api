package model

import "testing"

func baseState() DesiredState {
	return DesiredState{Version: 1, Generation: 1, NodeID: "sv1", Role: "physical", Network: NetworkSpec{Name: "o3-data", Subnet: "172.30.0.0/24"}, Containers: []ContainerSpec{{Name: "o3-panel-1", PanelID: "panel-1", Image: "example/node:v1", IPv4: "172.30.0.2"}}, Routes: []RouteSpec{{PublicPort: 30101, Protocol: "both", DestinationIP: "172.30.0.2", DestinationPort: 101, Mode: "local"}}}
}

func TestValidatePhysical(t *testing.T) {
	if err := baseState().Validate("sv1", "physical"); err != nil {
		t.Fatal(err)
	}
}

func TestDynamicValidationAllowsControllerRoleTransition(t *testing.T) {
	s := baseState()
	s.Role = "relay"
	s.Network = NetworkSpec{}
	s.Containers = nil
	s.Routes[0].Mode = "relay"
	if err := s.ValidateDynamic("sv1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate("sv1", "physical"); err == nil {
		t.Fatal("static validation unexpectedly accepted a role transition")
	}
}
func TestRejectDuplicateProtocolPort(t *testing.T) {
	s := baseState()
	s.Routes = append(s.Routes, RouteSpec{PublicPort: 30101, Protocol: "tcp", DestinationIP: "172.30.0.2", DestinationPort: 102, Mode: "local"})
	if err := s.Validate("sv1", "physical"); err == nil {
		t.Fatal("expected duplicate route rejection")
	}
}
func TestRejectOutOfRangePort(t *testing.T) {
	s := baseState()
	s.Routes[0].PublicPort = 9999
	if err := s.Validate("sv1", "physical"); err == nil {
		t.Fatal("expected out-of-range route rejection")
	}
}

func TestAllFiveDataPlaneClustersAreAccepted(t *testing.T) {
	for _, port := range []uint16{10000, 20000, 30000, 40000, 50000, 59999} {
		s := baseState()
		s.Routes[0].PublicPort = port
		if err := s.Validate("sv1", "physical"); err != nil {
			t.Fatalf("port %d was rejected: %v", port, err)
		}
	}
}

func TestContainerManagementRangeIsAccepted(t *testing.T) {
	for _, port := range []uint16{60000, 62050, 62999} {
		s := baseState()
		s.Routes[0].PublicPort = port
		if err := s.Validate("sv1", "physical"); err != nil {
			t.Fatalf("management port %d was rejected: %v", port, err)
		}
	}
}
func TestRelayCannotContainContainers(t *testing.T) {
	s := baseState()
	s.Role = "relay"
	s.Network = NetworkSpec{}
	s.Routes[0].Mode = "relay"
	if err := s.Validate("sv1", "relay"); err == nil {
		t.Fatal("expected relay container rejection")
	}
}

func TestExplicitContainerRetirement(t *testing.T) {
	s := baseState()
	s.RetireContainers = []string{"o3-retired-panel"}
	if err := s.Validate("sv1", "physical"); err != nil {
		t.Fatal(err)
	}
	s.RetireContainers = []string{"o3-panel-1"}
	if err := s.Validate("sv1", "physical"); err == nil {
		t.Fatal("expected desired/retired container collision rejection")
	}
}

func TestRelayCannotRetireContainers(t *testing.T) {
	s := baseState()
	s.Role = "relay"
	s.Network = NetworkSpec{}
	s.Containers = nil
	s.Routes[0].Mode = "relay"
	s.RetireContainers = []string{"o3-old"}
	if err := s.Validate("sv1", "relay"); err == nil {
		t.Fatal("expected relay retirement rejection")
	}
}

func TestPhysicalCanForwardAnExternalPanelRoute(t *testing.T) {
	s := baseState()
	s.Routes[0].Mode = "relay"
	s.Routes[0].DestinationIP = "192.0.2.10"
	if err := s.Validate("sv1", "physical"); err != nil {
		t.Fatal(err)
	}
}

func TestRejectHybridRole(t *testing.T) {
	s := baseState()
	s.Role = "hybrid"
	if err := s.Validate("sv1", "hybrid"); err == nil {
		t.Fatal("expected hybrid role rejection")
	}
}

func TestValidateContainerMaterial(t *testing.T) {
	s := baseState()
	s.Materials = []MaterialSpec{{Container: "o3-panel-1", Path: "certs/node.pem", ContentBase64: "Y2VydA==", Mode: 0600}}
	if err := s.Validate("sv1", "physical"); err != nil {
		t.Fatal(err)
	}
}

func TestRejectUnsafeContainerMaterial(t *testing.T) {
	s := baseState()
	s.Materials = []MaterialSpec{{Container: "o3-panel-1", Path: "../secret", ContentBase64: "Y2VydA==", Mode: 0600}}
	if err := s.Validate("sv1", "physical"); err == nil {
		t.Fatal("expected unsafe material path rejection")
	}
}

func TestContentHashIgnoresGenerationAndMaterialOrder(t *testing.T) {
	first := baseState()
	first.Materials = []MaterialSpec{
		{Container: "o3-panel-1", Path: "z", ContentBase64: "eg==", Mode: 0600},
		{Container: "o3-panel-1", Path: "a", ContentBase64: "YQ==", Mode: 0600},
	}
	second := first
	second.Generation = 999
	second.Materials = []MaterialSpec{first.Materials[1], first.Materials[0]}
	a, _ := first.ContentHash()
	b, _ := second.ContentHash()
	if a != b {
		t.Fatal("content hash changed for generation/order-only update")
	}
}
