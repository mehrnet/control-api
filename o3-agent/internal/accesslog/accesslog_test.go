package accesslog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sealTestBatch(t *testing.T, collector *Collector) string {
	t.Helper()
	spool := filepath.Join(collector.stateDir, "access-spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	collector.sequence++
	collector.pending = append(collector.pending, Event{
		Sequence: collector.sequence, ObservedAtMS: time.Now().UnixMilli(),
		PanelID: "panel-a", SourceIP: "198.51.100.7", Destination: "example.test",
		DestinationPort: 443, Network: "tcp", Outcome: "accepted",
	})
	collector.flush(spool)
	return spool
}

func TestParseAcceptedTCPWithIdentity(t *testing.T) {
	observed := time.Date(2026, 10, 11, 10, 30, 0, 0, time.UTC)
	event, ok := Parse(
		"2026/10/11 10:30:00 from 198.51.100.7:49152 accepted tcp:www.youtube.com:443 [de-1-reality -> direct] email: customer@example.test",
		observed,
		Source{ContainerName: "o3-panel-a", PanelID: "panel-a"},
	)
	if !ok {
		t.Fatal("expected an Xray access event")
	}
	if event.SourceIP != "198.51.100.7" || event.SourcePort != 49152 {
		t.Fatalf("unexpected source: %+v", event)
	}
	if event.Destination != "www.youtube.com" || event.DestinationPort != 443 {
		t.Fatalf("unexpected destination: %+v", event)
	}
	if event.InboundTag != "de-1-reality" || event.UserKey != "customer@example.test" {
		t.Fatalf("unexpected identity: %+v", event)
	}
	if event.Network != "tcp" || event.Outcome != "accepted" || event.PanelID != "panel-a" {
		t.Fatalf("unexpected dimensions: %+v", event)
	}
}

func TestParseUDPIPv6(t *testing.T) {
	event, ok := Parse(
		"from [2001:db8::10]:53000 accepted udp:[2001:4860:4860::8888]:53 [dns-in >> direct]",
		time.Now(), Source{ContainerName: "node", PanelID: "panel"},
	)
	if !ok || event.SourceIP != "2001:db8::10" || event.Destination != "2001:4860:4860::8888" {
		t.Fatalf("unexpected IPv6 event: ok=%v event=%+v", ok, event)
	}
	if event.DestinationPort != 53 || event.InboundTag != "dns-in" || event.Network != "udp" {
		t.Fatalf("unexpected UDP event: %+v", event)
	}
}

func TestParseRejectedConnectionWithoutIdentityAsUnknown(t *testing.T) {
	event, ok := Parse(
		"from 203.0.113.44:53210 rejected tcp:192.0.2.20:443 [de-1-reality -> blocked]",
		time.Now(), Source{ContainerName: "node", PanelID: "panel"},
	)
	if !ok {
		t.Fatal("expected an unauthenticated Xray access event")
	}
	if event.UserKey != "" || event.Outcome != "rejected" {
		t.Fatalf("unknown identity must remain an empty first-class value: %+v", event)
	}
	if event.SourceIP != "203.0.113.44" || event.DestinationPort != 443 {
		t.Fatalf("unexpected unknown event dimensions: %+v", event)
	}
}

func TestParseIgnoresNonAccessLog(t *testing.T) {
	if _, ok := Parse("failed to load config.json", time.Now(), Source{}); ok {
		t.Fatal("non-access log was accepted")
	}
}

func TestCollectorRecoversSequenceAndCursorFromDurableSpool(t *testing.T) {
	stateDir := t.TempDir()
	spool := filepath.Join(stateDir, "access-spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := batch{
		Version: 1, NodeID: "zone-a", InstanceID: "instance-a", BootID: "boot-a",
		FirstSequence: 41, LastSequence: 42,
		Events: []Event{{Sequence: 41}, {Sequence: 42}},
		Cursors: map[string]cursor{"container-a": {
			Path: "/var/lib/docker/a.log", Inode: 123, Offset: 456,
		}},
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if err := json.NewEncoder(writer).Encode(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(spool, "00000000000000000041-00000000000000000042.json.gz")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	collector := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	if collector.sequence != 42 || collector.cursors["container-a"].Offset != 456 {
		t.Fatalf("spool state was not recovered: sequence=%d cursors=%+v", collector.sequence, collector.cursors)
	}
}

func TestCollectorRestoresPersistedConfigAfterRestart(t *testing.T) {
	stateDir := t.TempDir()
	first := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	first.UpdateConfig(Config{
		Enabled: true, RetentionHours: 12, MaxSpoolBytes: 32 << 20,
		BatchEvents: 250, UploadURL: "https://o3.example/access",
	})
	restarted := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	if !restarted.config.Enabled || !restarted.status.Enabled ||
		restarted.config.BatchEvents != 250 || restarted.config.RetentionHours != 12 ||
		restarted.config.UploadURL != "https://o3.example/access" {
		t.Fatalf("persisted access config was not restored: %+v", restarted.config)
	}
}

func TestCollectorRestoresLifetimeDropCountersAfterRestart(t *testing.T) {
	stateDir := t.TempDir()
	first := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	first.status.DroppedBatches = 2
	first.status.DroppedEvents = 700
	first.saveState()

	restarted := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	status := restarted.Snapshot()
	if status.DroppedBatches != 2 || status.DroppedEvents != 700 {
		t.Fatalf("drop counters were not durable: %+v", status)
	}
}

func TestEdgeSamplesBecomeDurableUnknownCounterDeltas(t *testing.T) {
	collector := New("zone-a", "instance-a", "boot-a", "token", t.TempDir(), nil)
	collector.UpdateConfig(Config{Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20, BatchEvents: 50})
	current := uint64(7)
	collector.SetEdgeProvider(func(context.Context) ([]EdgeSample, error) {
		return []EdgeSample{{Event: Event{PanelID: "panel-a", ContainerName: "edge-ingress", SourceIP: "198.51.100.8", SourcePort: 49152, PublicPort: 31583, TranslatedSourcePort: 62001, Destination: "192.0.2.2", DestinationPort: 443, Network: "tcp", Outcome: "nat_mapping"}, PublicPort: 31583, Cumulative: current}}, nil
	})
	collector.readEdge(context.Background())
	if len(collector.pending) != 1 || collector.pending[0].UserKey != "" || collector.pending[0].Count != 7 {
		t.Fatalf("unexpected first edge event: %+v", collector.pending)
	}
	if collector.pending[0].SourcePort != 49152 || collector.pending[0].PublicPort != 31583 || collector.pending[0].TranslatedSourcePort != 62001 {
		t.Fatalf("edge tuple was not retained: %+v", collector.pending[0])
	}
	collector.pending = nil
	current = 10
	collector.readEdge(context.Background())
	if len(collector.pending) != 1 || collector.pending[0].Count != 3 {
		t.Fatalf("expected monotonic delta: %+v", collector.pending)
	}
}

func TestUploadRetainsBatchUntilSequenceIsAcknowledged(t *testing.T) {
	responses := make(chan string, 2)
	responses <- `{"status":"accepted","ack_sequence":0}`
	responses <- `{"status":"accepted","ack_sequence":1}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(<-responses))
	}))
	defer server.Close()

	collector := New("zone-a", "instance-a", "boot-a", "token", t.TempDir(), nil)
	collector.UpdateConfig(Config{Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20, BatchEvents: 50, UploadURL: server.URL})
	spool := sealTestBatch(t, collector)

	collector.uploadOne(context.Background(), spool)
	files, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
	if len(files) != 1 {
		t.Fatalf("batch was deleted before its sequence was acknowledged: %v", files)
	}
	collector.uploadOne(context.Background(), spool)
	files, _ = filepath.Glob(filepath.Join(spool, "*.json.gz"))
	if len(files) != 0 {
		t.Fatalf("acknowledged batch was not removed: %v", files)
	}
}

func TestUploadRetainsBatchOnMalformedSuccessfulResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer server.Close()

	collector := New("zone-a", "instance-a", "boot-a", "token", t.TempDir(), nil)
	collector.UpdateConfig(Config{Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20, BatchEvents: 50, UploadURL: server.URL})
	spool := sealTestBatch(t, collector)
	collector.uploadOne(context.Background(), spool)
	files, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
	if len(files) != 1 {
		t.Fatal("batch was deleted after a malformed controller response")
	}
}

func TestShutdownSealsPendingBatchBeforeCollectorStops(t *testing.T) {
	collector := New("zone-a", "instance-a", "boot-a", "token", t.TempDir(), func(context.Context) ([]Source, error) {
		return nil, nil
	})
	collector.UpdateConfig(Config{Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20, BatchEvents: 50})
	collector.sequence = 1
	collector.pending = []Event{{Sequence: 1, ObservedAtMS: time.Now().UnixMilli(), PanelID: "panel-a"}}
	ctx, cancel := context.WithCancel(context.Background())
	go collector.Run(ctx)
	cancel()
	if !collector.Wait(2 * time.Second) {
		t.Fatal("collector did not finish its shutdown flush")
	}
	files, _ := filepath.Glob(filepath.Join(collector.stateDir, "access-spool", "*.json.gz"))
	if len(files) != 1 {
		t.Fatalf("pending shutdown batch was not sealed: %v", files)
	}
}
