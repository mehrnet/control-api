package nft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strings"

	"github.com/mehrnet/o3-agent/internal/model"
)

const EdgeTableName = "o3_edge"

type EdgeCounter struct {
	Protocol             string
	Kind                 string
	SourceIP             string
	SourcePort           uint16
	PublicPort           uint16
	TranslatedSourcePort uint16
	Packets              uint64
	Bytes                uint64
}

func (CommandRunner) EdgeTableExists() bool {
	return exec.Command("nft", "list", "table", "ip", EdgeTableName).Run() == nil
}

func (CommandRunner) EdgeSchemaCurrent() bool {
	output, err := exec.Command("nft", "-j", "list", "table", "ip", EdgeTableName).Output()
	return err == nil && edgeSchemaCurrent(output)
}

func edgeSchemaCurrent(data []byte) bool {
	var doc struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	sets := map[string]bool{}
	emptyPorts := map[string]bool{}
	sampled := map[string]bool{}
	for _, item := range doc.NFTables {
		if raw, ok := item["set"]; ok {
			var ports struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			}
			if json.Unmarshal(raw, &ports) == nil && (ports.Name == "tcp_ports" || ports.Name == "udp_ports") {
				emptyPorts[ports.Name] = len(ports.Elem) == 0
			}

			var set struct {
				Name string            `json:"name"`
				Type []string          `json:"type"`
				Elem []json.RawMessage `json:"elem"`
			}
			if json.Unmarshal(raw, &set) == nil {
				expected := "ipv4_addr.inet_service.inet_service.inet_service"
				if set.Name == "tcp_attempts" || set.Name == "udp_attempts" {
					expected = "ipv4_addr.inet_service"
				}
				sets[set.Name] = strings.Join(set.Type, ".") == expected
			}
		}
		if raw, ok := item["rule"]; ok {
			var rule struct {
				Chain string `json:"chain"`
				Expr  []struct {
					Match struct {
						Op    string                     `json:"op"`
						Left  map[string]json.RawMessage `json:"left"`
						Right json.RawMessage            `json:"right"`
					} `json:"match"`
				} `json:"expr"`
			}
			if json.Unmarshal(raw, &rule) != nil || rule.Chain != "postrouting" {
				continue
			}
			for _, expr := range rule.Expr {
				match := expr.Match
				var operands []json.RawMessage
				var zero, mask int
				if match.Op != "==" || json.Unmarshal(match.Right, &zero) != nil || zero != 0 || json.Unmarshal(match.Left["&"], &operands) != nil || len(operands) != 2 || json.Unmarshal(operands[1], &mask) != nil || mask != 63 {
					continue
				}
				var value struct {
					Payload struct {
						Protocol string `json:"protocol"`
						Field    string `json:"field"`
					} `json:"payload"`
				}
				if json.Unmarshal(operands[0], &value) == nil && value.Payload.Field == "sport" {
					sampled[value.Payload.Protocol] = true
				}
			}
		}
	}
	return sets["tcp_attempts"] && sets["udp_attempts"] && sets["tcp_nat"] && sets["udp_nat"] && (sampled["tcp"] || emptyPorts["tcp_ports"]) && (sampled["udp"] || emptyPorts["udp_ports"])
}

func (CommandRunner) EdgeCounters(ctx context.Context) ([]EdgeCounter, error) {
	output, err := exec.CommandContext(ctx, "nft", "-j", "list", "table", "ip", EdgeTableName).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft edge counters: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return ParseEdgeCounters(output)
}

// ParseEdgeCounters intentionally accepts the two JSON shapes emitted by
// nftables 1.0.x: elements may be inline values or elem objects carrying a
// val/counter pair.
func ParseEdgeCounters(data []byte) ([]EdgeCounter, error) {
	var document struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("decode edge counters: %w", err)
	}
	result := []EdgeCounter{}
	for _, object := range document.NFTables {
		raw, ok := object["set"]
		if !ok {
			continue
		}
		var set struct {
			Name string            `json:"name"`
			Elem []json.RawMessage `json:"elem"`
		}
		if json.Unmarshal(raw, &set) != nil || (set.Name != "tcp_attempts" && set.Name != "udp_attempts" && set.Name != "tcp_nat" && set.Name != "udp_nat") {
			continue
		}
		protocol := strings.TrimSuffix(strings.TrimSuffix(set.Name, "_attempts"), "_nat")
		kind := "edge_attempt"
		if strings.HasSuffix(set.Name, "_nat") {
			kind = "nat_mapping"
		}
		for _, item := range set.Elem {
			counter, ok := parseEdgeElement(item, protocol, kind)
			if ok {
				result = append(result, counter)
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Protocol != result[j].Protocol {
			return result[i].Protocol < result[j].Protocol
		}
		if result[i].SourceIP != result[j].SourceIP {
			return result[i].SourceIP < result[j].SourceIP
		}
		return result[i].PublicPort < result[j].PublicPort
	})
	return result, nil
}

func parseEdgeElement(raw json.RawMessage, protocol, kind string) (EdgeCounter, bool) {
	var wrapped struct {
		Elem *struct {
			Val     json.RawMessage `json:"val"`
			Counter struct {
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"elem"`
	}
	if json.Unmarshal(raw, &wrapped) != nil || wrapped.Elem == nil {
		return EdgeCounter{}, false
	}
	var value struct {
		Concat []json.RawMessage `json:"concat"`
	}
	if json.Unmarshal(wrapped.Elem.Val, &value) != nil || (len(value.Concat) != 2 && len(value.Concat) != 3 && len(value.Concat) != 4) {
		return EdgeCounter{}, false
	}
	var source string
	var sourcePort, publicPort uint16
	if json.Unmarshal(value.Concat[0], &source) != nil {
		return EdgeCounter{}, false
	}
	var translatedSourcePort uint16
	if len(value.Concat) >= 3 {
		if json.Unmarshal(value.Concat[1], &sourcePort) != nil || json.Unmarshal(value.Concat[2], &publicPort) != nil {
			return EdgeCounter{}, false
		}
		if len(value.Concat) == 4 && json.Unmarshal(value.Concat[3], &translatedSourcePort) != nil {
			return EdgeCounter{}, false
		}
	} else if json.Unmarshal(value.Concat[1], &publicPort) != nil {
		return EdgeCounter{}, false
	}
	return EdgeCounter{Protocol: protocol, Kind: kind, SourceIP: source, SourcePort: sourcePort, PublicPort: publicPort, TranslatedSourcePort: translatedSourcePort,
		Packets: wrapped.Elem.Counter.Packets, Bytes: wrapped.Elem.Counter.Bytes}, true
}

func edgePorts(routes []model.RouteSpec, protocol string) []uint16 {
	seen := map[uint16]bool{}
	for _, route := range routes {
		if !route.EdgeAccounted || route.PublicPort < model.MinPublicPort {
			continue
		}
		if route.Protocol == protocol || route.Protocol == "both" {
			seen[route.PublicPort] = true
		}
	}
	ports := make([]uint16, 0, len(seen))
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports
}

func EdgePolicyHash(routes []model.RouteSpec) string {
	value, _ := json.Marshal(map[string]any{
		"schema": 5, "nat_sample_modulus": 64,
		"tcp": edgePorts(routes, "tcp"), "udp": edgePorts(routes, "udp"),
	})
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func RenderEdge(routes []model.RouteSpec, replace bool) string {
	tcp, udp := edgePorts(routes, "tcp"), edgePorts(routes, "udp")
	if replace {
		var b strings.Builder
		for _, item := range []struct {
			name  string
			ports []uint16
		}{{"tcp_ports", tcp}, {"udp_ports", udp}} {
			fmt.Fprintf(&b, "flush set ip %s %s\n", EdgeTableName, item.name)
			if len(item.ports) > 0 {
				fmt.Fprintf(&b, "add element ip %s %s { ", EdgeTableName, item.name)
				for i, p := range item.ports {
					if i > 0 {
						b.WriteString(", ")
					}
					fmt.Fprintf(&b, "%d", p)
				}
				b.WriteString(" }\n")
			}
		}
		b.WriteString("flush chain ip " + EdgeTableName + " prerouting\n")
		if len(tcp) > 0 {
			b.WriteString("add rule ip " + EdgeTableName + " prerouting ct state new tcp flags & (syn | ack) == syn tcp dport @tcp_ports update @tcp_attempts { ip saddr . tcp dport counter }\n")
		}
		if len(udp) > 0 {
			b.WriteString("add rule ip " + EdgeTableName + " prerouting ct state new udp dport @udp_ports update @udp_attempts { ip saddr . udp dport counter }\n")
		}
		return b.String()
	}
	var b strings.Builder
	b.WriteString("table ip " + EdgeTableName + " {\n")
	for _, item := range []struct {
		name  string
		ports []uint16
	}{{"tcp_ports", tcp}, {"udp_ports", udp}} {
		fmt.Fprintf(&b, "  set %s { type inet_service;", item.name)
		if len(item.ports) > 0 {
			b.WriteString(" elements = { ")
			for i, p := range item.ports {
				if i > 0 {
					b.WriteString(", ")
				}
				fmt.Fprintf(&b, "%d", p)
			}
			b.WriteString(" }")
		}
		b.WriteString("; }\n")
	}
	// Pre-auth counters deliberately omit the ephemeral client source port.
	// This keeps DDoS visibility per client/public port without creating one
	// nft set element for every connection.
	for _, name := range []string{"tcp_attempts", "udp_attempts"} {
		fmt.Fprintf(&b, "  set %s { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 5m; gc-interval 30s; size 65536; counter; }\n", name)
	}
	for _, name := range []string{"tcp_nat", "udp_nat"} {
		fmt.Fprintf(&b, "  set %s { type ipv4_addr . inet_service . inet_service . inet_service; flags dynamic,timeout; timeout 2m; gc-interval 15s; size 32768; counter; }\n", name)
	}
	b.WriteString("  chain prerouting { type filter hook prerouting priority mangle; policy accept;\n")
	if len(tcp) > 0 {
		b.WriteString("    ct state new tcp flags & (syn | ack) == syn tcp dport @tcp_ports update @tcp_attempts { ip saddr . tcp dport counter }\n")
	}
	if len(udp) > 0 {
		b.WriteString("    ct state new udp dport @udp_ports update @udp_attempts { ip saddr . udp dport counter }\n")
	}
	b.WriteString("  }\n}\n")
	// This filter hook runs immediately after o3_agent's srcnat hook (priority
	// 100), so packet sport is the translated relay port while ct original still
	// exposes the customer tuple and public O3 port.
	insert := "  chain postrouting { type filter hook postrouting priority 101; policy accept;\n"
	if len(tcp) > 0 {
		insert += "    meta mark 0x03000001 ct state new meta l4proto tcp tcp sport & 0x003f == 0 update @tcp_nat { ct original ip saddr . ct original proto-src . ct original proto-dst . tcp sport counter }\n"
	}
	if len(udp) > 0 {
		insert += "    meta mark 0x03000001 ct state new meta l4proto udp udp sport & 0x003f == 0 update @udp_nat { ct original ip saddr . ct original proto-src . ct original proto-dst . udp sport counter }\n"
	}
	insert += "  }\n}\n"
	value := b.String()
	return strings.TrimSuffix(value, "}\n") + insert
}

// RenderEdgeMigration replaces only the observational table. Forwarding lives
// in o3_agent, so this atomic schema change cannot interrupt routed traffic.
func RenderEdgeMigration(routes []model.RouteSpec) string {
	return "delete table ip " + EdgeTableName + "\n" + RenderEdge(routes, false)
}
