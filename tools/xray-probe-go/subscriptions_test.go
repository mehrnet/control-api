package main

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestDecodeSubscriptionAndParseVLESSReality(t *testing.T) {
	uri := "vless://11bfc336-a0cc-4fd4-95be-831579465d3d@example.com:443?encryption=none&security=reality&sni=www.example.com&fp=chrome&pbk=public-key&sid=01234567&type=tcp#Reality"
	encoded := base64.RawURLEncoding.EncodeToString([]byte(uri))
	rows := decodeSubscription([]byte(encoded))
	if len(rows) != 1 || rows[0] != uri {
		t.Fatalf("unexpected decoded rows: %#v", rows)
	}
	row, ok := parseShareLink(uri, true)
	if !ok || row.Config.EndpointHost != "example.com" || row.Config.Security != "reality" {
		t.Fatalf("unexpected parsed row: %#v", row)
	}
	var outbound map[string]any
	if err := json.Unmarshal(row.Config.Outbound, &outbound); err != nil {
		t.Fatal(err)
	}
	stream := outbound["streamSettings"].(map[string]any)
	reality := stream["realitySettings"].(map[string]any)
	if reality["serverName"] != "www.example.com" || reality["publicKey"] != "public-key" {
		t.Fatalf("reality metadata changed: %#v", reality)
	}
}

func TestIgnoredEndpointsRemainVisible(t *testing.T) {
	for _, uri := range []string{
		"vless://id@always.update.please:443?type=tcp#Version",
		"ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@127.0.0.1:8388#Local",
	} {
		row, ok := parseShareLink(uri, true)
		if !ok || row.DisplayState != "ignored" || row.Status != "ignored" {
			t.Fatalf("endpoint was not retained as ignored: %#v", row)
		}
	}
}

func TestVmessDisplayNameDoesNotChangeConnectionIdentity(t *testing.T) {
	payload := map[string]any{
		"v": "2", "ps": "Primary", "add": "vm.example.com", "port": "443",
		"id": "11bfc336-a0cc-4fd4-95be-831579465d3d", "aid": "0",
		"net": "ws", "host": "cdn.example.com", "path": "/ws", "tls": "tls",
	}
	links := []subscriptionRow{}
	for _, name := range []string{"Primary", "Backup"} {
		payload["ps"] = name
		encoded, _ := json.Marshal(payload)
		row, ok := parseShareLink("vmess://"+base64.RawURLEncoding.EncodeToString(encoded), true)
		if !ok {
			t.Fatal("vmess was not parsed")
		}
		links = append(links, row)
	}
	if links[0].Config.ConnectionID != links[1].Config.ConnectionID {
		t.Fatal("display name changed canonical connection identity")
	}
	if links[0].Config.ConfigID == links[1].Config.ConfigID {
		t.Fatal("display rows must retain distinct config identities")
	}
}

func TestPinOutboundPreservesProtocolNames(t *testing.T) {
	row, ok := parseShareLink("vless://id@edge.example.com:443?security=tls&sni=sni.example.com&type=ws&host=host.example.com&path=%2Fws", true)
	if !ok {
		t.Fatal("link was not parsed")
	}
	pinned, err := pinOutbound(row.Config, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	var outbound map[string]any
	_ = json.Unmarshal(pinned.Outbound, &outbound)
	settings := outbound["settings"].(map[string]any)
	endpoint := settings["vnext"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)
	if endpoint["address"] != "192.0.2.10" {
		t.Fatalf("endpoint was not pinned: %#v", endpoint)
	}
	if stream["tlsSettings"].(map[string]any)["serverName"] != "sni.example.com" {
		t.Fatal("SNI changed while pinning")
	}
	if stream["wsSettings"].(map[string]any)["headers"].(map[string]any)["Host"] != "host.example.com" {
		t.Fatal("Host changed while pinning")
	}
}

func TestSubscriptionFetchRowMatchesPythonContract(t *testing.T) {
	value := rowMap(subscriptionRow{Config: inputConfig{
		PanelID: "panel-1", ConfigID: "subscription-fetch",
		Remark: "Subscription endpoint", Protocol: "subscription",
		EndpointHost: "sub.example.com", EndpointPort: 443,
	}, Status: "ok"})
	for _, forbidden := range []string{"connection_id", "transport", "security", "subscription_index"} {
		if _, exists := value[forbidden]; exists {
			t.Fatalf("empty optional field %q must be omitted: %#v", forbidden, value)
		}
	}
	if value["status"] != "ok" || value["endpoint_host"] != "sub.example.com" {
		t.Fatalf("unexpected fetch row: %#v", value)
	}
}

func TestProbeResultPreservesDiagnosticContract(t *testing.T) {
	value := resultMap(result{
		Status: "failed", Error: "timeout",
		LatencySemantics: "embedded_xray_warmup_then_minimum_of_three",
		TargetAttempts:   []attempt{{TargetURL: "https://example.com/", Error: "timeout"}},
	}, inputConfig{PanelID: "panel-1", ConfigID: "config-1"})
	if value["latency_semantics"] == nil || value["target_attempts"] == nil {
		t.Fatalf("probe diagnostics were omitted: %#v", value)
	}
}

func TestMinimumUsesFastestWarmSample(t *testing.T) {
	if value := minimum([]float64{184.5, 121.25, 162.0}); value != 121.25 {
		t.Fatalf("expected fastest warm sample, got %v", value)
	}
}
