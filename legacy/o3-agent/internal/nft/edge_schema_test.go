package nft

import (
	"fmt"
	"strings"
	"testing"
)

func schemaFixture(mask int, omit string) []byte {
	sets := `{"set":{"name":"tcp_attempts","type":["ipv4_addr","inet_service"]}},{"set":{"name":"udp_attempts","type":["ipv4_addr","inet_service"]}},{"set":{"name":"tcp_nat","type":["ipv4_addr","inet_service","inet_service","inet_service"]}},{"set":{"name":"udp_nat","type":["ipv4_addr","inet_service","inet_service","inet_service"]}}`
	rules := ""
	for _, protocol := range []string{"tcp", "udp"} {
		if protocol == omit {
			continue
		}
		rules += fmt.Sprintf(`,{"rule":{"chain":"postrouting","expr":[{"match":{"op":"==","left":{"&":[{"payload":{"protocol":"%s","field":"sport"}},%d]},"right":0}}]}}`, protocol, mask)
	}
	return []byte(`{"nftables":[` + sets + rules + `]}`)
}

func TestEdgeSchemaUsesNumericJSONMask(t *testing.T) {
	if !edgeSchemaCurrent(schemaFixture(63, "")) {
		t.Fatal("decimal mask must be accepted")
	}
	for _, invalid := range [][]byte{schemaFixture(31, ""), schemaFixture(63, "udp"), []byte(`{"nftables":[]}`), []byte(`not json`)} {
		if edgeSchemaCurrent(invalid) {
			t.Fatal("incomplete or invalid schema accepted")
		}
	}
}

func TestEdgeSchemaRejectsLegacyAttemptTuple(t *testing.T) {
	current := schemaFixture(63, "")
	legacy := []byte(strings.ReplaceAll(string(current), `"type":["ipv4_addr","inet_service"]`, `"type":["ipv4_addr","inet_service","inet_service"]`))
	if edgeSchemaCurrent(legacy) {
		t.Fatal("legacy attempt tuple requires an observational-table migration")
	}
}
