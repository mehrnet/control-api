package nft

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/mehrnet/o3-agent/internal/model"
)

const TableName = "o3_agent"

type Runner interface {
	TableExists() bool
	MeterTableExists() bool
	EdgeTableExists() bool
	EdgeSchemaCurrent() bool
	RoutingMatches([]model.RouteSpec) error
	Apply(script string) error
	MeterCounters() ([]KernelCounter, error)
	EdgeCounters(context.Context) ([]EdgeCounter, error)
}

type CommandRunner struct{}

func (CommandRunner) TableExists() bool {
	return exec.Command("nft", "list", "table", "ip", TableName).Run() == nil
}

// RoutingMatches verifies live kernel maps and hooked chains instead of
// trusting only the persisted desired-state hash. Callers keep this out of
// high-frequency telemetry and use it for reconciliation/drift repair.
func (CommandRunner) RoutingMatches(routes []model.RouteSpec) error {
	tcp, udp := expand(routes)
	wantMaps := map[string]map[uint16]string{
		"tcp_routes": entryMap(tcp),
		"udp_routes": entryMap(udp),
	}
	out, err := exec.Command("nft", "-j", "list", "table", "ip", TableName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("read routing table: %w: %s", err, bytes.TrimSpace(out))
	}
	var document struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &document); err != nil {
		return fmt.Errorf("decode routing table: %w", err)
	}
	seenMaps := map[string]bool{}
	seenChains := map[string]bool{}
	for _, object := range document.NFTables {
		if raw, ok := object["map"]; ok {
			var value struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			}
			if json.Unmarshal(raw, &value) != nil {
				continue
			}
			want, tracked := wantMaps[value.Name]
			if !tracked {
				continue
			}
			got, parseErr := parseMapElements(value.Elem)
			if parseErr != nil {
				return fmt.Errorf("decode %s: %w", value.Name, parseErr)
			}
			if !sameEntries(want, got) {
				return fmt.Errorf("routing map %s differs: desired=%d actual=%d", value.Name, len(want), len(got))
			}
			seenMaps[value.Name] = true
		}
		if raw, ok := object["chain"]; ok {
			var value struct {
				Name string `json:"name"`
				Hook string `json:"hook"`
			}
			if json.Unmarshal(raw, &value) == nil &&
				((value.Name == "prerouting" && value.Hook == "prerouting") ||
					(value.Name == "postrouting" && value.Hook == "postrouting")) {
				seenChains[value.Name] = true
			}
		}
	}
	for name := range wantMaps {
		if !seenMaps[name] {
			return fmt.Errorf("routing map %s is missing", name)
		}
	}
	for _, name := range []string{"prerouting", "postrouting"} {
		if !seenChains[name] {
			return fmt.Errorf("routing chain %s is missing or unhooked", name)
		}
	}
	return nil
}

func entryMap(entries []entry) map[uint16]string {
	result := make(map[uint16]string, len(entries))
	for _, item := range entries {
		result[item.port] = item.ip + ":" + strconv.Itoa(int(item.dest))
	}
	return result
}

func parseMapElements(elements []json.RawMessage) (map[uint16]string, error) {
	result := make(map[uint16]string, len(elements))
	for _, raw := range elements {
		var pair []json.RawMessage
		if err := json.Unmarshal(raw, &pair); err != nil || len(pair) != 2 {
			return nil, fmt.Errorf("invalid map element")
		}
		var port uint16
		if err := json.Unmarshal(pair[0], &port); err != nil {
			return nil, err
		}
		var target struct {
			Concat []json.RawMessage `json:"concat"`
		}
		if err := json.Unmarshal(pair[1], &target); err != nil || len(target.Concat) != 2 {
			return nil, fmt.Errorf("invalid target for port %d", port)
		}
		var address string
		var destination uint16
		if err := json.Unmarshal(target.Concat[0], &address); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(target.Concat[1], &destination); err != nil {
			return nil, err
		}
		result[port] = address + ":" + strconv.Itoa(int(destination))
	}
	return result, nil
}

func sameEntries(left, right map[uint16]string) bool {
	if len(left) != len(right) {
		return false
	}
	for port, target := range left {
		if right[port] != target {
			return false
		}
	}
	return true
}

func (CommandRunner) Apply(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply: %w: %s", err, bytes.TrimSpace(output))
	}
	return nil
}

type entry struct {
	port uint16
	ip   string
	dest uint16
	mode string
}

func Render(routes []model.RouteSpec, replace bool) string {
	tcp, udp := expand(routes)
	if replace {
		return renderMapUpdate(tcp, udp)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s {\n", TableName)
	renderMap(&b, "tcp_routes", tcp)
	renderMap(&b, "udp_routes", udp)
	renderSet(&b, "relay_tcp_ports", relayPorts(tcp))
	renderSet(&b, "relay_udp_ports", relayPorts(udp))
	b.WriteString("  chain prerouting {\n    type nat hook prerouting priority dstnat; policy accept;\n")
	if len(relayPorts(tcp)) > 0 {
		b.WriteString("    tcp dport @relay_tcp_ports meta mark set 0x03000001\n")
	}
	if len(relayPorts(udp)) > 0 {
		b.WriteString("    udp dport @relay_udp_ports meta mark set 0x03000001\n")
	}
	if len(tcp) > 0 {
		b.WriteString("    dnat ip to tcp dport map @tcp_routes\n")
	}
	if len(udp) > 0 {
		b.WriteString("    dnat ip to udp dport map @udp_routes\n")
	}
	b.WriteString("  }\n  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n")
	if len(relayPorts(tcp))+len(relayPorts(udp)) > 0 {
		b.WriteString("    meta mark 0x03000001 masquerade\n")
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

// renderMapUpdate leaves the hooked NAT table in place and atomically swaps
// map/set contents plus the tiny hook chains. Refreshing the chains matters
// when a protocol is introduced after bootstrap: an initially empty UDP map
// means the original table has no UDP DNAT rule. The single nft transaction
// has no partially-applied state and does not remove conntrack entries.
func renderMapUpdate(tcp, udp []entry) string {
	var b strings.Builder
	for _, item := range []struct {
		name    string
		entries []entry
	}{
		{"tcp_routes", tcp},
		{"udp_routes", udp},
	} {
		fmt.Fprintf(&b, "flush map ip %s %s\n", TableName, item.name)
		if len(item.entries) > 0 {
			fmt.Fprintf(&b, "add element ip %s %s { ", TableName, item.name)
			for i, e := range item.entries {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "%d : %s . %d", e.port, e.ip, e.dest)
			}
			b.WriteString(" }\n")
		}
	}
	for _, item := range []struct {
		name  string
		ports []uint16
	}{
		{"relay_tcp_ports", relayPorts(tcp)},
		{"relay_udp_ports", relayPorts(udp)},
	} {
		fmt.Fprintf(&b, "flush set ip %s %s\n", TableName, item.name)
		if len(item.ports) > 0 {
			fmt.Fprintf(&b, "add element ip %s %s { ", TableName, item.name)
			for i, port := range item.ports {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "%d", port)
			}
			b.WriteString(" }\n")
		}
	}
	b.WriteString("flush chain ip " + TableName + " prerouting\n")
	if len(relayPorts(tcp)) > 0 {
		b.WriteString("add rule ip " + TableName + " prerouting tcp dport @relay_tcp_ports meta mark set 0x03000001\n")
	}
	if len(relayPorts(udp)) > 0 {
		b.WriteString("add rule ip " + TableName + " prerouting udp dport @relay_udp_ports meta mark set 0x03000001\n")
	}
	if len(tcp) > 0 {
		b.WriteString("add rule ip " + TableName + " prerouting dnat ip to tcp dport map @tcp_routes\n")
	}
	if len(udp) > 0 {
		b.WriteString("add rule ip " + TableName + " prerouting dnat ip to udp dport map @udp_routes\n")
	}
	b.WriteString("flush chain ip " + TableName + " postrouting\n")
	if len(relayPorts(tcp))+len(relayPorts(udp)) > 0 {
		b.WriteString("add rule ip " + TableName + " postrouting meta mark 0x03000001 masquerade\n")
	}
	return b.String()
}

func expand(routes []model.RouteSpec) (tcp, udp []entry) {
	for _, route := range routes {
		e := entry{route.PublicPort, route.DestinationIP, route.DestinationPort, route.Mode}
		if route.Protocol == "tcp" || route.Protocol == "both" {
			tcp = append(tcp, e)
		}
		if route.Protocol == "udp" || route.Protocol == "both" {
			udp = append(udp, e)
		}
	}
	sort.Slice(tcp, func(i, j int) bool { return tcp[i].port < tcp[j].port })
	sort.Slice(udp, func(i, j int) bool { return udp[i].port < udp[j].port })
	return
}

func renderMap(b *strings.Builder, name string, entries []entry) {
	fmt.Fprintf(b, "  map %s {\n    type inet_service : ipv4_addr . inet_service\n", name)
	if len(entries) > 0 {
		b.WriteString("    elements = { ")
		for i, e := range entries {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, "%d : %s . %d", e.port, e.ip, e.dest)
		}
		b.WriteString(" }\n")
	}
	b.WriteString("  }\n")
}

func relayPorts(entries []entry) []uint16 {
	var ports []uint16
	for _, e := range entries {
		if e.mode == "relay" {
			ports = append(ports, e.port)
		}
	}
	return ports
}

func renderSet(b *strings.Builder, name string, ports []uint16) {
	fmt.Fprintf(b, "  set %s {\n    type inet_service\n", name)
	if len(ports) > 0 {
		b.WriteString("    elements = { ")
		for i, port := range ports {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(b, "%d", port)
		}
		b.WriteString(" }\n")
	}
	b.WriteString("  }\n")
}
