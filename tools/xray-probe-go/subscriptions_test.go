package main

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
)

func healthyProbeControls() map[string]any {
	return map[string]any{
		"controller": map[string]any{"ok": true, "latency_ms": float64(120)},
		"canaries":   []map[string]any{{"ok": true}},
		"dns":        []map[string]any{{"ok": true}, {"ok": true}},
		"websites":   []map[string]any{{"ok": true}, {"ok": true}},
	}
}

func TestAdaptiveProbeScheduleStartsAtThreeAndBacksOff(t *testing.T) {
	healthy := healthyProbeControls()
	schedule := scheduleForCycle(4, healthy, probeState{})
	if schedule.Workers != 3 || schedule.Reason != "healthy_controls" {
		t.Fatalf("stable path should start at three workers: %#v", schedule)
	}
	if schedule.BatchSize != 10 || schedule.BatchPause != time.Second ||
		schedule.JitterMin != 100*time.Millisecond || schedule.JitterMax != 300*time.Millisecond {
		t.Fatalf("unexpected bounded schedule: %#v", schedule)
	}
	degraded := healthyProbeControls()
	degraded["canaries"] = []map[string]any{{"ok": false}}
	schedule = scheduleForCycle(4, degraded, probeState{})
	if schedule.Workers != 2 || schedule.Reason != "degraded_controls" {
		t.Fatalf("degraded controls must reduce concurrency: %#v", schedule)
	}
	schedule = scheduleForCycle(3, healthy, probeState{LastFailureRatio: 0.75})
	if schedule.Workers != 3 || schedule.Reason != "healthy_controls" {
		t.Fatalf("destination failures must not throttle the probe scheduler: %#v", schedule)
	}
}

func TestFailureRatioAndWorkerBounds(t *testing.T) {
	if boundedWorkers(0) != 1 || boundedWorkers(7) != 4 {
		t.Fatal("worker bounds were not enforced")
	}
	rows := []map[string]any{
		{"status": "ok"}, {"status": "failed"}, {"status": "unavailable"},
		{"status": "not_run"}, {"status": "ignored"},
	}
	if value := failureRatio(rows); value != 0.5 {
		t.Fatalf("unexpected failure ratio: %v", value)
	}
}

func TestProbeCycleBudgetScalesWithWorkWithoutCompetingWithChildTimeouts(t *testing.T) {
	schedule := probeSchedule{
		Workers: 2, BatchSize: 10, BatchPause: time.Second,
		JitterMax: 300 * time.Millisecond,
	}
	if got := probeCycleBudget(10, schedule); got != reporterProbeMinCycleBudget {
		t.Fatalf("small runs should retain the minimum safety budget: %s", got)
	}
	got := probeCycleBudget(100, schedule)
	if got <= reporterProbeMinCycleBudget {
		t.Fatalf("large runs must receive a workload-derived budget: %s", got)
	}
	minimumWorstCase := 50 * reporterProbeHardTimeout
	if got <= minimumWorstCase {
		t.Fatalf("cycle budget must exceed serialized child deadlines: %s", got)
	}
	if got := probeCycleBudget(10_000, schedule); got != reporterProbeMaxCycleBudget {
		t.Fatalf("cycle budget must remain bounded: %s", got)
	}
}

func TestCycleMetadataCarriesMonotonicIdentity(t *testing.T) {
	state := probeState{
		BootID: "boot-a", CycleSequence: 7, CycleState: "completed",
		CycleStartedWallMS: 10_000, CycleStartedUptimeMS: 2_000,
		CompletedWallMS: 14_000, CompletedUptimeMS: 6_000,
	}
	value := cycleMetadata(state, 120, "completed", 14_100, 6_100, 84, 84)
	if value["probe_contract_version"] != 3 || value["cycle_id"] != "boot-a:7" {
		t.Fatalf("unexpected cycle identity: %#v", value)
	}
	if value["next_cycle_due_uptime_ms"] != int64(126_000) {
		t.Fatalf("unexpected monotonic deadline: %#v", value)
	}
	if value["configs_expected"] != 84 || value["configs_completed"] != 84 {
		t.Fatalf("unexpected progress: %#v", value)
	}
}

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

func TestParsedOutboundPreservesEndpointAndProtocolNames(t *testing.T) {
	row, ok := parseShareLink("vless://id@edge.example.com:443?security=tls&sni=sni.example.com&type=ws&host=host.example.com&path=%2Fws", true)
	if !ok {
		t.Fatal("link was not parsed")
	}
	var outbound map[string]any
	_ = json.Unmarshal(row.Config.Outbound, &outbound)
	settings := outbound["settings"].(map[string]any)
	endpoint := settings["vnext"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)
	if endpoint["address"] != "edge.example.com" {
		t.Fatalf("Xray must resolve the original endpoint: %#v", endpoint)
	}
	if stream["tlsSettings"].(map[string]any)["serverName"] != "sni.example.com" {
		t.Fatal("SNI changed while pinning")
	}
	if stream["wsSettings"].(map[string]any)["headers"].(map[string]any)["Host"] != "host.example.com" {
		t.Fatal("Host changed while pinning")
	}
}

func TestCandidateRewriteChangesOnlyNetworkDestination(t *testing.T) {
	row, ok := parseShareLink("vless://id@edge.example.com:443?security=tls&sni=sni.example.com&type=ws&host=host.example.com&path=%2Fws", true)
	if !ok {
		t.Fatal("link was not parsed")
	}
	rewritten, err := rewriteOutboundAddress(row.Config, "192.0.2.44")
	if err != nil {
		t.Fatal(err)
	}
	var outbound map[string]any
	if err := json.Unmarshal(rewritten.Outbound, &outbound); err != nil {
		t.Fatal(err)
	}
	settings := outbound["settings"].(map[string]any)
	endpoint := settings["vnext"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)
	if endpoint["address"] != "192.0.2.44" {
		t.Fatalf("candidate address was not installed: %#v", endpoint)
	}
	if stream["tlsSettings"].(map[string]any)["serverName"] != "sni.example.com" {
		t.Fatal("candidate rewrite changed SNI")
	}
	if stream["wsSettings"].(map[string]any)["headers"].(map[string]any)["Host"] != "host.example.com" {
		t.Fatal("candidate rewrite changed HTTP Host")
	}
	if rewritten.EndpointHost != "edge.example.com" {
		t.Fatal("candidate rewrite changed the user-facing endpoint identity")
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
		Status: "ok", NativeDelayMS: 91.5, NativeSamplesMS: []float64{110, 91.5},
		WarmTTFBMS: 91.5, WarmMinTTFBMS: 73.25, WarmSamplesMS: []float64{84, 73.25, 80},
		LatencySemantics: "v2rayng_native_measure_outbound_delay_minimum_of_two",
		TargetAttempts:   []attempt{{TargetURL: "https://www.gstatic.com/generate_204", SamplesMS: []float64{110, 91.5}}},
	}, inputConfig{PanelID: "panel-1", ConfigID: "config-1"})
	if value["latency_semantics"] == nil || value["target_attempts"] == nil {
		t.Fatalf("probe diagnostics were omitted: %#v", value)
	}
	if value["native_delay_ms"] != 91.5 || value["warm_ttfb_ms"] != 91.5 {
		t.Fatalf("native result or compatibility alias was omitted: %#v", value)
	}
	if value["warm_min_ttfb_ms"] != 73.25 {
		t.Fatalf("legacy warm metric was not preserved separately: %#v", value)
	}
}

func TestMinimumUsesFastestSample(t *testing.T) {
	if value := minimum([]float64{184.5, 121.25, 162.0}); value != 121.25 {
		t.Fatalf("expected fastest warm sample, got %v", value)
	}
}

func TestRuntimeForcesIPv4WithoutDroppingSocketOptions(t *testing.T) {
	payload, _, err := runtimeConfig([]inputConfig{{Outbound: json.RawMessage(`{
		"protocol":"vless",
		"streamSettings":{"sockopt":{"tcpKeepAliveIdle":90}}
	}`)}})
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	outbound := document["outbounds"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)
	sockopt := stream["sockopt"].(map[string]any)
	if sockopt["domainStrategy"] != "UseIPv4" {
		t.Fatalf("runtime did not force IPv4: %#v", sockopt)
	}
	if sockopt["tcpKeepAliveIdle"] != float64(90) {
		t.Fatalf("runtime dropped existing socket options: %#v", sockopt)
	}
}

func TestIPv4OnlyRuntimeIsAcceptedByXray(t *testing.T) {
	payload, _, err := runtimeConfig([]inputConfig{{
		Outbound: json.RawMessage(`{"protocol":"freedom","settings":{}}`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.StartInstance("json", payload)
	if err != nil {
		t.Fatalf("Xray rejected IPv4-only runtime: %v", err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
}
