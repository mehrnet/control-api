package nft

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mehrnet/o3-agent/internal/model"
)

// Run explicitly on a Linux test host with CAP_SYS_ADMIN/CAP_NET_ADMIN.
// Every nft command runs inside a disposable network namespace.
func TestEdgeKernelTransactions(t *testing.T) {
	if os.Getenv("O3_TEST_NFT_NETNS") != "1" {
		t.Skip("requires opt-in isolated kernel nftables test")
	}
	routes := []model.RouteSpec{{PublicPort: 31583, Protocol: "both", EdgeAccounted: true}}
	initial := RenderEdge(routes, false)
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "preserve_counters_on_update", true: "migrate_legacy_attempt_key"}[legacy], func(t *testing.T) {
			directory := t.TempDir()
			first := initial
			next := RenderEdge([]model.RouteSpec{{PublicPort: 31584, Protocol: "both", EdgeAccounted: true}}, true)
			if legacy {
				first = strings.ReplaceAll(first, "type ipv4_addr . inet_service;", "type ipv4_addr . inet_service . inet_service;")
				first = strings.ReplaceAll(first, "ip saddr . tcp dport counter", "ip saddr . tcp sport . tcp dport counter")
				first = strings.ReplaceAll(first, "ip saddr . udp dport counter", "ip saddr . udp sport . udp dport counter")
				next = RenderEdgeMigration(routes)
			} else {
				first += "add element ip o3_edge tcp_attempts { 198.51.100.7 . 31583 counter packets 3 bytes 180 }\n"
			}
			first = "table ip o3_agent {\n chain sentinel {\n }\n}\n" + first
			for name, body := range map[string]string{"first": first, "next": next} {
				if err := os.WriteFile(filepath.Join(directory, name), []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			script := `set -eu
nft -f "$1"
nft -j list table ip o3_edge > "$3"
nft -f "$2"
nft list table ip o3_agent >/dev/null
nft -j list table ip o3_edge`
			beforePath := filepath.Join(directory, "before.json")
			cmd := exec.Command("unshare", "--net", "--", "sh", "-c", script, "edge-test", filepath.Join(directory, "first"), filepath.Join(directory, "next"), beforePath)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("isolated kernel transaction: %v: %s", err, output)
			}
			before, err := os.ReadFile(beforePath)
			if err != nil {
				t.Fatal(err)
			}
			if edgeSchemaCurrent(before) == legacy {
				t.Fatal("incorrect initial schema classification")
			}
			if !edgeSchemaCurrent(output) {
				t.Fatal("kernel schema is not current after transaction")
			}
			if !legacy {
				counters, err := ParseEdgeCounters(output)
				if err != nil {
					t.Fatal(err)
				}
				if len(counters) != 1 || counters[0].Packets != 3 || counters[0].PublicPort != 31583 {
					t.Fatalf("update lost existing counters: %+v", counters)
				}
			}
		})
	}
}
