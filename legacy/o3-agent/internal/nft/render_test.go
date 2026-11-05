package nft

import (
	"strings"
	"testing"

	"github.com/mehrnet/o3-agent/internal/model"
)

func TestRenderMapsAndRelayMark(t *testing.T) {
	s := Render([]model.RouteSpec{
		{PublicPort: 31583, Protocol: "both", DestinationIP: "10.30.5.2", DestinationPort: 83, Mode: "relay"},
		{PublicPort: 30101, Protocol: "tcp", DestinationIP: "172.30.0.2", DestinationPort: 101, Mode: "local"},
	}, true)
	for _, want := range []string{
		"flush map ip o3_agent tcp_routes",
		"flush set ip o3_agent relay_tcp_ports",
		"flush chain ip o3_agent prerouting",
		"30101 : 172.30.0.2 . 101",
		"31583 : 10.30.5.2 . 83",
		"add element ip o3_agent relay_tcp_ports { 31583 }",
		"add rule ip o3_agent prerouting dnat ip to tcp dport map @tcp_routes",
		"add rule ip o3_agent prerouting dnat ip to udp dport map @udp_routes",
		"add rule ip o3_agent postrouting meta mark 0x03000001 masquerade",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "delete table") {
		t.Fatalf("update must not delete the hooked table:\n%s", s)
	}
}

func BenchmarkRenderFullPortRange(b *testing.B) {
	routes := make([]model.RouteSpec, 0, model.MaxPublicPort-model.MinPublicPort+1)
	for port := model.MinPublicPort; port <= model.MaxPublicPort; port++ {
		routes = append(routes, model.RouteSpec{PublicPort: uint16(port), Protocol: "both", DestinationIP: "192.0.2.10", DestinationPort: uint16(port), Mode: "relay"})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Render(routes, false)
	}
}

func TestRenderMeterUsesCounterMapsAndStableGroups(t *testing.T) {
	routes := []model.RouteSpec{
		{PublicPort: 31583, Protocol: "both", DestinationIP: "192.0.2.5", DestinationPort: 83, Mode: "relay", PanelID: "premium", BackendID: "sv1", EdgeAccounted: true},
		{PublicPort: 31584, Protocol: "tcp", DestinationIP: "192.0.2.5", DestinationPort: 84, Mode: "relay", PanelID: "premium", BackendID: "sv1", EdgeAccounted: true},
	}
	groups := MeterGroups(routes)
	if len(groups) != 2 {
		t.Fatalf("groups=%d", len(groups))
	}
	script := RenderMeter(routes, true)
	byPort := map[uint16]MeterGroup{}
	for _, group := range groups {
		byPort[group.PublicPort] = group
	}
	for _, want := range []string{
		"delete table ip o3_meter", "type inet_service : counter",
		"31583 : \"m_" + byPort[31583].MeterID + "_tu\"",
		"31584 : \"m_" + byPort[31584].MeterID + "_tu\"",
		"ct direction original counter name ct original proto-dst map @tcp_up",
		"ct direction reply counter name ct original proto-dst map @udp_down",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in:\n%s", want, script)
		}
	}
	if MeterPolicyHash(routes) != MeterPolicyHash(append([]model.RouteSpec(nil), routes...)) {
		t.Fatal("meter policy hash is unstable")
	}
}

func TestPhysicalMeterKeepsPerInboundAttribution(t *testing.T) {
	routes := []model.RouteSpec{
		{PublicPort: 31583, Protocol: "both", DestinationIP: "192.0.2.5", DestinationPort: 83, PanelID: "premium", BackendID: "sv1", InboundID: "83", EdgeAccounted: true},
		{PublicPort: 31584, Protocol: "tcp", DestinationIP: "192.0.2.5", DestinationPort: 84, PanelID: "premium", BackendID: "sv1", InboundID: "84", EdgeAccounted: true},
	}
	groups := MeterGroupsForRole(routes, "physical")
	if len(groups) != 2 || groups[0].PublicPort == 0 || groups[1].PublicPort == 0 {
		t.Fatalf("physical groups should retain route identity: %+v", groups)
	}
}

func TestMeterIgnoresDownstreamHop(t *testing.T) {
	routes := []model.RouteSpec{
		{PublicPort: 31583, Protocol: "both", PanelID: "premium", Scope: "hop", EdgeAccounted: false},
		{PublicPort: 31584, Protocol: "both", PanelID: "premium", Scope: "edge", EdgeAccounted: true},
	}
	groups := MeterGroupsForRole(routes, "physical")
	if len(groups) != 1 || groups[0].PublicPort != 31584 {
		t.Fatalf("only the first receiver may be metered: %+v", groups)
	}
}

func TestParseMeterCounters(t *testing.T) {
	values, err := ParseMeterCounters([]byte(`{"nftables":[{"metainfo":{}},{"counter":{"name":"m_abc_tu","packets":7,"bytes":9223372036854775808}},{"counter":{"name":"other","packets":1,"bytes":2}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0].Name != "m_abc_tu" || values[0].Packets != 7 || values[0].Bytes != uint64(9223372036854775808) {
		t.Fatalf("unexpected counters: %+v", values)
	}
}

func TestRenderEdgeTracksOnlyCanonicalIngressAndPreservesDynamicSets(t *testing.T) {
	routes := []model.RouteSpec{
		{PublicPort: 31583, Protocol: "both", EdgeAccounted: true},
		{PublicPort: 31584, Protocol: "tcp", EdgeAccounted: false},
	}
	initial := RenderEdge(routes, false)
	for _, want := range []string{"table ip o3_edge", "type ipv4_addr . inet_service", "size 32768", "ip saddr . tcp dport", "ip saddr . udp dport", "tcp sport & 0x003f == 0", "ct original ip saddr . ct original proto-src . ct original proto-dst . tcp sport", "type filter hook postrouting priority 101", "counter"} {
		if !strings.Contains(initial, want) {
			t.Fatalf("missing %q in:\n%s", want, initial)
		}
	}
	if strings.Contains(initial, "31584") {
		t.Fatalf("downstream route was recorded:\n%s", initial)
	}
	update := RenderEdge(routes, true)
	for _, proto := range []string{"tcp", "udp"} {
		if strings.Contains(update, "ip saddr . "+proto+" sport") || !strings.Contains(update, "ip saddr . "+proto+" dport counter") {
			t.Fatal("update must use the same two-field attempt key as initial creation")
		}
	}
	if strings.Contains(update, "flush set ip o3_edge tcp_attempts") || strings.Contains(update, "delete table") {
		t.Fatalf("policy update must preserve live source counters:\n%s", update)
	}
	if !strings.Contains(update, "flush set ip o3_edge tcp_ports") {
		t.Fatalf("missing static port update:\n%s", update)
	}
}

func TestParseEdgeCounters(t *testing.T) {
	payload := []byte(`{"nftables":[{"set":{"name":"tcp_attempts","elem":[{"elem":{"val":{"concat":["198.51.100.7",31583]},"counter":{"packets":12,"bytes":720}}}]}},{"set":{"name":"udp_attempts","elem":[{"elem":{"val":{"concat":["203.0.113.9",31584]},"counter":{"packets":4,"bytes":512}}}]}}]}`)
	values, err := ParseEdgeCounters(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 2 || values[0].Protocol != "tcp" || values[0].SourceIP != "198.51.100.7" || values[0].PublicPort != 31583 || values[0].Packets != 12 {
		t.Fatalf("unexpected edge counters: %+v", values)
	}
}

func TestParseTupleEdgeCounters(t *testing.T) {
	payload := []byte(`{"nftables":[{"set":{"name":"tcp_attempts","elem":[{"elem":{"val":{"concat":["198.51.100.7",49152,31583]},"counter":{"packets":2,"bytes":120}}}]}}]}`)
	values, err := ParseEdgeCounters(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0].SourcePort != 49152 || values[0].PublicPort != 31583 {
		t.Fatalf("unexpected tuple edge counters: %+v", values)
	}
}

func TestParseNATTranslationCounters(t *testing.T) {
	payload := []byte(`{"nftables":[{"set":{"name":"tcp_nat","elem":[{"elem":{"val":{"concat":["198.51.100.7",49152,31583,62001]},"counter":{"packets":1,"bytes":60}}}]}}]}`)
	values, err := ParseEdgeCounters(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0].Kind != "nat_mapping" || values[0].SourcePort != 49152 || values[0].PublicPort != 31583 || values[0].TranslatedSourcePort != 62001 {
		t.Fatalf("unexpected NAT counters: %+v", values)
	}
}

func TestRenderEdgeMigrationOnlyReplacesObservationalTable(t *testing.T) {
	script := RenderEdgeMigration([]model.RouteSpec{{
		PublicPort: 31583, Protocol: "tcp", EdgeAccounted: true,
	}})
	if !strings.HasPrefix(script, "delete table ip o3_edge\n") || strings.Contains(script, "o3_agent") {
		t.Fatalf("unsafe edge migration:\n%s", script)
	}
}
