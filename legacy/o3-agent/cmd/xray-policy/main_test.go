package main

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestProtection(t *testing.T) {
	original := []byte(`{"inbounds":[{"tag":"client","protocol":"vless","settings":{"clients":[{"id":"keep-me"}]}},{"tag":"api","protocol":"dokodemo-door"}],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"inboundTag":["client"],"outboundTag":"direct"}]}}`)
	first, err := protect(original)
	if err != nil {
		t.Fatal(err)
	}
	second, err := protect(first)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("not idempotent")
	}
	var c map[string]any
	json.Unmarshal(first, &c)
	rules := c["routing"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 || rules[0].(map[string]any)["protocol"].([]any)[0] != "bittorrent" {
		t.Fatal("deny must precede permissive route")
	}
	ins := c["inbounds"].([]any)
	if _, ok := ins[1].(map[string]any)["sniffing"]; ok {
		t.Fatal("API inbound changed")
	}
	if ins[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any)[0].(map[string]any)["id"] != "keep-me" {
		t.Fatal("client altered")
	}
}
func TestExistingBlockAndSniffing(t *testing.T) {
	out, err := protect([]byte(`{"inbounds":[{"tag":"ss","protocol":"shadowsocks","sniffing":{"enabled":false,"destOverride":["tls"],"routeOnly":false,"metadataOnly":true}}],"outbounds":[{"tag":"BLOCK","protocol":"blackhole"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	json.Unmarshal(out, &c)
	if len(c["outbounds"].([]any)) != 1 {
		t.Fatal("duplicate blackhole")
	}
	s := c["inbounds"].([]any)[0].(map[string]any)["sniffing"].(map[string]any)
	if s["enabled"] != true || s["metadataOnly"] != false || s["routeOnly"] != false {
		t.Fatal("sniffing not preserved/enabled")
	}
}
func TestRejectMalformed(t *testing.T) {
	for _, raw := range []string{`{`, `{"inbounds":[{"protocol":"vless"}],"outbounds":[]}`, `{"inbounds":[{"protocol":"vless","tag":"c"}],"outbounds":[],"routing":{"rules":"bad"}}`} {
		if _, err := protect([]byte(raw)); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
}
