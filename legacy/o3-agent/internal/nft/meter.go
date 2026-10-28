package nft

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strings"

	"github.com/mehrnet/o3-agent/internal/model"
)

const MeterTableName = "o3_meter"

type KernelCounter struct {
	Name    string
	Packets uint64
	Bytes   uint64
}

type MeterGroup struct {
	MeterID       string `json:"meter_id"`
	PanelID       string `json:"panel_id"`
	BackendID     string `json:"backend_id"`
	BackendIP     string `json:"backend_ip"`
	PublicPort    uint16 `json:"public_port"`
	InboundID     string `json:"inbound_id"`
	Protocol      string `json:"protocol"`
	CoreID        string `json:"core_id"`
	InboundTag    string `json:"inbound_tag"`
	Scope         string `json:"scope"`
	EdgeAccounted bool   `json:"edge_accounted"`
}

type meterPolicy struct {
	Groups []MeterGroup       `json:"groups"`
	Ports  []meterPolicyEntry `json:"ports"`
}

type meterPolicyEntry struct {
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
	MeterID  string `json:"meter_id"`
}

func (CommandRunner) MeterTableExists() bool {
	return exec.Command("nft", "list", "table", "ip", MeterTableName).Run() == nil
}

func (CommandRunner) MeterCounters() ([]KernelCounter, error) {
	output, err := exec.Command("nft", "-j", "list", "counters", "table", "ip", MeterTableName).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft meter counters: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return ParseMeterCounters(output)
}

func ParseMeterCounters(data []byte) ([]KernelCounter, error) {
	var payload struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("decode nft counters: %w", err)
	}
	result := make([]KernelCounter, 0, len(payload.NFTables))
	for _, item := range payload.NFTables {
		raw, ok := item["counter"]
		if !ok {
			continue
		}
		var counter struct {
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
			Bytes   uint64 `json:"bytes"`
		}
		if err := json.Unmarshal(raw, &counter); err != nil {
			return nil, fmt.Errorf("decode nft counter: %w", err)
		}
		if strings.HasPrefix(counter.Name, "m_") {
			result = append(result, KernelCounter{Name: counter.Name, Packets: counter.Packets, Bytes: counter.Bytes})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func MeterPolicyHash(routes []model.RouteSpec) string {
	return MeterPolicyHashForRole(routes, "relay")
}

func MeterPolicyHashForRole(routes []model.RouteSpec, role string) string {
	policy := buildMeterPolicy(routes, true, role)
	b, _ := json.Marshal(policy)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func MeterGroups(routes []model.RouteSpec) []MeterGroup {
	return MeterGroupsForRole(routes, "relay")
}

func MeterGroupsForRole(routes []model.RouteSpec, role string) []MeterGroup {
	return buildMeterPolicy(routes, true, role).Groups
}

func RenderMeter(routes []model.RouteSpec, replace bool) string {
	return RenderMeterForRole(routes, replace, "relay")
}

func RenderMeterForRole(routes []model.RouteSpec, replace bool, role string) string {
	policy := buildMeterPolicy(routes, true, role)
	var b strings.Builder
	if replace {
		fmt.Fprintf(&b, "delete table ip %s\n", MeterTableName)
	}
	fmt.Fprintf(&b, "table ip %s {\n", MeterTableName)
	for _, group := range policy.Groups {
		for _, suffix := range []string{"tu", "td", "uu", "ud"} {
			fmt.Fprintf(&b, "  counter m_%s_%s {}\n", group.MeterID, suffix)
		}
	}
	for _, spec := range []struct{ name, protocol, suffix string }{
		{"tcp_up", "tcp", "tu"}, {"tcp_down", "tcp", "td"},
		{"udp_up", "udp", "uu"}, {"udp_down", "udp", "ud"},
	} {
		fmt.Fprintf(&b, "  map %s {\n    type inet_service : counter\n", spec.name)
		entries := make([]meterPolicyEntry, 0)
		for _, entry := range policy.Ports {
			if entry.Protocol == spec.protocol {
				entries = append(entries, entry)
			}
		}
		if len(entries) > 0 {
			b.WriteString("    elements = { ")
			for i, entry := range entries {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "%d : \"m_%s_%s\"", entry.Port, entry.MeterID, spec.suffix)
			}
			b.WriteString(" }\n")
		}
		b.WriteString("  }\n")
	}
	b.WriteString("  chain forward {\n    type filter hook forward priority filter; policy accept;\n")
	if hasProtocol(policy.Ports, "tcp") {
		b.WriteString("    meta l4proto tcp ct direction original counter name ct original proto-dst map @tcp_up\n")
		b.WriteString("    meta l4proto tcp ct direction reply counter name ct original proto-dst map @tcp_down\n")
	}
	if hasProtocol(policy.Ports, "udp") {
		b.WriteString("    meta l4proto udp ct direction original counter name ct original proto-dst map @udp_up\n")
		b.WriteString("    meta l4proto udp ct direction reply counter name ct original proto-dst map @udp_down\n")
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

func buildMeterPolicy(routes []model.RouteSpec, routeAware bool, role string) meterPolicy {
	type groupKey struct {
		panel, backendID, backendIP, inboundID, protocol, coreID, inboundTag, scope string
		publicPort                                                                  uint16
		edgeAccounted                                                               bool
	}
	groupsByKey := map[groupKey]MeterGroup{}
	entries := make([]meterPolicyEntry, 0)
	for _, route := range routes {
		// A route is accounted only on the first O3 receiver selected for the
		// customer-facing host.  Downstream physical/relay hops still install
		// forwarding rules, but never contribute to panel traffic totals.
		if route.PublicPort < model.MinPublicPort || route.PanelID == "" || !route.EdgeAccounted {
			continue
		}
		backendID := route.BackendID
		if backendID == "" {
			backendID = route.DestinationIP
		}
		key := groupKey{panel: route.PanelID, backendID: backendID, backendIP: route.DestinationIP}
		if routeAware {
			key.inboundID, key.protocol, key.publicPort = route.InboundID, route.Protocol, route.PublicPort
			key.coreID, key.inboundTag, key.scope, key.edgeAccounted = route.CoreID, route.InboundTag, route.Scope, route.EdgeAccounted
		}
		group, ok := groupsByKey[key]
		if !ok {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\x00%t", key.panel, key.backendID, key.backendIP, key.publicPort, key.inboundID, key.protocol, key.coreID, key.scope, key.edgeAccounted)))
			group = MeterGroup{MeterID: hex.EncodeToString(sum[:6]), PanelID: key.panel, BackendID: key.backendID, BackendIP: key.backendIP, PublicPort: key.publicPort, InboundID: key.inboundID, Protocol: key.protocol, CoreID: key.coreID, InboundTag: key.inboundTag, Scope: key.scope, EdgeAccounted: key.edgeAccounted}
			groupsByKey[key] = group
		}
		protocols := []string{route.Protocol}
		if route.Protocol == "both" {
			protocols = []string{"tcp", "udp"}
		}
		for _, protocol := range protocols {
			entries = append(entries, meterPolicyEntry{Port: route.PublicPort, Protocol: protocol, MeterID: group.MeterID})
		}
	}
	groups := make([]MeterGroup, 0, len(groupsByKey))
	for _, group := range groupsByKey {
		groups = append(groups, group)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].MeterID < groups[j].MeterID })
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Protocol != entries[j].Protocol {
			return entries[i].Protocol < entries[j].Protocol
		}
		return entries[i].Port < entries[j].Port
	})
	return meterPolicy{Groups: groups, Ports: entries}
}

func hasProtocol(entries []meterPolicyEntry, protocol string) bool {
	for _, entry := range entries {
		if entry.Protocol == protocol {
			return true
		}
	}
	return false
}
