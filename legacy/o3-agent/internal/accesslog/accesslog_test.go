package accesslog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func writeTestBatch(t *testing.T, spool, name string, value batch) string {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(spool, name)
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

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
		BatchEvents: 250, FlushIntervalSeconds: 7,
		UploadURL: "https://o3.example/access",
	})
	restarted := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	if !restarted.config.Enabled || !restarted.status.Enabled ||
		restarted.config.BatchEvents != 250 || restarted.config.RetentionHours != 12 ||
		restarted.config.FlushIntervalSeconds != 7 ||
		restarted.config.UploadURL != "https://o3.example/access" {
		t.Fatalf("persisted access config was not restored: %+v", restarted.config)
	}
}

func TestCollectorFlushesOnIntervalOrFullBatch(t *testing.T) {
	collector := New("zone-a", "instance-a", "boot-a", "token", t.TempDir(), nil)
	collector.UpdateConfig(Config{
		Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20,
		BatchEvents: 50, FlushIntervalSeconds: 5,
	})
	collector.pending = append(collector.pending, Event{Sequence: 1})
	now := time.Now()
	if collector.flushDue(now, now.Add(4*time.Second)) {
		t.Fatal("partial batch became due before its configured interval")
	}
	if !collector.flushDue(now, now.Add(5*time.Second)) {
		t.Fatal("partial batch did not become due at its configured interval")
	}
	for len(collector.pending) < collector.config.BatchEvents {
		collector.pending = append(collector.pending, Event{Sequence: uint64(len(collector.pending) + 1)})
	}
	if !collector.batchFull() {
		t.Fatal("full batch was not recognized")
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

func TestAdaptiveSpoolCapacityUsesDiskHeadroomButStaysBounded(t *testing.T) {
	directory := t.TempDir()
	limit := filesystemSpoolLimit(directory, 0, 128<<20)
	if limit < 128<<20 || limit > 512<<20 {
		t.Fatalf("unexpected adaptive capacity: %d", limit)
	}
}

func TestAdaptiveSpoolCapacityReclaimsConfiguredDiskReserve(t *testing.T) {
	const gib = int64(1 << 30)
	if got := calculateSpoolLimit(512<<20, 128<<20, 20*gib, gib); got != 0 {
		t.Fatalf("expected spool eviction below the 2 GiB reserve, got %d", got)
	}
	if got := calculateSpoolLimit(512<<20, 128<<20, 20*gib, 2*gib); got != 512<<20 {
		t.Fatalf("existing spool should fit exactly at reserve boundary, got %d", got)
	}
}

func TestPressureEvictsUnauthenticatedNoiseBeforeValuableEvents(t *testing.T) {
	stateDir := t.TempDir()
	spool := filepath.Join(stateDir, "access-spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	low := writeTestBatch(t, spool, "00000000000000000001-00000000000000000001.json.gz", batch{
		Version: 1, FirstSequence: 1, LastSequence: 1,
		Events: []Event{{Sequence: 1, Outcome: "rejected", SourceIP: "198.51.100.1"}},
	})
	high := writeTestBatch(t, spool, "00000000000000000002-00000000000000000002.json.gz", batch{
		Version: 1, FirstSequence: 2, LastSequence: 2,
		Events: []Event{{Sequence: 2, Outcome: "accepted", UserKey: "customer@example.test"}},
	})
	highInfo, _ := os.Stat(high)
	collector := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	collector.UpdateConfig(Config{Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20, BatchEvents: 50})
	collector.spoolLimit = func(string, int64, int64) int64 { return highInfo.Size() }
	collector.enforceSpool(spool)
	if _, err := os.Stat(low); !os.IsNotExist(err) {
		t.Fatalf("low-value batch was retained: %v", err)
	}
	if _, err := os.Stat(high); err != nil {
		t.Fatalf("valuable batch was evicted: %v", err)
	}
}

func TestCorruptBatchIsQuarantinedWithoutBlockingQueue(t *testing.T) {
	stateDir := t.TempDir()
	spool := filepath.Join(stateDir, "access-spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(spool, "00000000000000000001-00000000000000000001.json.gz")
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	collector := New("zone-a", "instance-a", "boot-a", "token", stateDir, nil)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("corrupt batch remained in active queue: %v", err)
	}
	status := collector.Snapshot()
	if status.CorruptBatches != 1 || status.QuarantineBytes == 0 {
		t.Fatalf("quarantine was not reported: %+v", status)
	}
}

func TestAgentRestartsReplayEveryAccessBatchAcrossControllerOutage(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(stateDir, "access-spool"), 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(stateDir, "container-json.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	accepted := map[uint64]Event{}
	available := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		up := available
		mu.Unlock()
		if !up {
			http.Error(w, "controller restarting", http.StatusServiceUnavailable)
			return
		}
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var payload batch
		if err := json.NewDecoder(reader).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		for _, event := range payload.Events {
			accepted[event.Sequence] = event
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "accepted", "ack_sequence": payload.LastSequence})
	}))
	defer server.Close()

	provider := func(context.Context) ([]Source, error) {
		return []Source{{ContainerName: "node-a", PanelID: "panel-a", Path: logPath}}, nil
	}
	const total = 12
	for cycle := 0; cycle < 3; cycle++ {
		collector := New("zone-a", "instance-a", "boot-a", "token", stateDir, provider)
		collector.UpdateConfig(Config{Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20, BatchEvents: 50, UploadURL: server.URL})
		collector.refreshSources(context.Background())
		file, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		for index := 0; index < total/3; index++ {
			user := cycle*(total/3) + index
			line := fmt.Sprintf(`{"log":"from 198.51.100.%d:5000 accepted tcp:example.test:443 [in >> direct] email: user-%d","time":"%s"}`+"\n", user+1, user, time.Now().UTC().Format(time.RFC3339Nano))
			if _, err := file.WriteString(line); err != nil {
				t.Fatal(err)
			}
		}
		_ = file.Close()
		collector.readSources()
		collector.flush(filepath.Join(stateDir, "access-spool"))
		collector.uploadOne(context.Background(), filepath.Join(stateDir, "access-spool"))
	}
	mu.Lock()
	available = true
	mu.Unlock()
	collector := New("zone-a", "instance-a", "boot-a", "token", stateDir, provider)
	collector.UpdateConfig(Config{Enabled: true, RetentionHours: 24, MaxSpoolBytes: 16 << 20, BatchEvents: 50, UploadURL: server.URL})
	for {
		files, _ := filepath.Glob(filepath.Join(stateDir, "access-spool", "*.json.gz"))
		if len(files) == 0 {
			break
		}
		collector.uploadOne(context.Background(), filepath.Join(stateDir, "access-spool"))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(accepted) != total {
		t.Fatalf("expected %d durable events after restarts, got %d", total, len(accepted))
	}
}

func TestRawCaptureRetainsUnmatchedAndPartialDockerLines(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "access-spool"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "docker.log")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	collector := New("n", "i", "b", "token", dir, func(context.Context) ([]Source, error) {
		return []Source{{ContainerName: "c", PanelID: "p", Path: path}}, nil
	})
	collector.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20})
	collector.refreshSources(context.Background())
	raw := "{\"log\":\"not an access event\"}\n"
	if err := os.WriteFile(path, []byte(raw+"partial"), 0600); err != nil {
		t.Fatal(err)
	}
	collector.readSources()
	if len(collector.pending) != 1 || collector.pending[0].RawDocker != raw {
		t.Fatalf("raw data lost: %+v", collector.pending)
	}
	collector.flush(filepath.Join(dir, "access-spool"))
	files, _ := filepath.Glob(filepath.Join(dir, "access-spool", "*.json.gz"))
	if len(files) != 1 {
		t.Fatalf("missing spool: %v", files)
	}
	payload, err := readBatch(files[0])
	if err != nil || payload.Version != 2 {
		t.Fatalf("invalid raw envelope: %+v %v", payload, err)
	}
	collector.enforceSpool(filepath.Join(dir, "access-spool"))
	if _, err := os.Stat(files[0]); err != nil {
		t.Fatal("unacknowledged raw spool removed", err)
	}
}

func TestRawSpoolPressurePausesEdgeSamplingWithoutAdvancingCounters(t *testing.T) {
	collector := New("n", "i", "b", "token", t.TempDir(), nil)
	collector.UpdateConfig(Config{Enabled: true, RawRecords: true, MaxSpoolBytes: 16 << 20})
	called := false
	collector.edgeProvider = func(context.Context) ([]EdgeSample, error) {
		called = true
		return nil, nil
	}
	collector.status.SpoolBytes = 16 << 20
	collector.readEdge(context.Background())
	if called || len(collector.pending) != 0 {
		t.Fatal("full raw spool must pause edge sampling")
	}
	collector.status.SpoolBytes = 0
	collector.readEdge(context.Background())
	if !called {
		t.Fatal("sampling must resume after acknowledged uploads free space")
	}
}

func TestRawSpoolMaintenanceDoesNotDecodeQueuedPayloads(t *testing.T) {
	dir := t.TempDir()
	collector := New("n", "i", "b", "token", dir, nil)
	spool := filepath.Join(dir, "access-spool")
	if err := os.MkdirAll(spool, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(spool, "00000000000000000001-00000000000000000001.json.gz")
	payload := []byte("maintenance must not interpret payloads")
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	collector.UpdateConfig(Config{Enabled: true, RawRecords: true, MaxSpoolBytes: 16 << 20})
	collector.enforceSpool(spool)
	saved, err := os.ReadFile(path)
	if err != nil || string(saved) != string(payload) {
		t.Fatal("raw maintenance interpreted or moved queued data", err)
	}
	if collector.status.CorruptBatches != 0 || collector.status.SpoolBatches != 1 {
		t.Fatalf("unexpected maintenance status: %+v", collector.status)
	}
}

func TestIndependentRawSourcesKeepActualContainerAndDurableCursors(t *testing.T) {
	dir := t.TempDir()
	spool := filepath.Join(dir, "access-spool")
	_ = os.MkdirAll(spool, 0700)
	first, second := filepath.Join(dir, "docker.jsonl"), filepath.Join(dir, "sockets.jsonl")
	_ = os.WriteFile(first, []byte("{\"log\":\"docker\"}\n"), 0600)
	_ = os.WriteFile(second, []byte("{\"log\":\"O3_SOCKET original data\"}\n"), 0600)
	provider := func(context.Context) ([]Source, error) {
		return []Source{{ContainerName: "c", PanelID: "p", Path: first}, {ID: "c:socket-audit", ContainerName: "c", PanelID: "p", Path: second}}, nil
	}
	c := New("n", "i", "b", "token", dir, provider)
	c.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20})
	c.refreshSources(context.Background())
	c.readSources()
	if len(c.pending) != 2 || len(c.cursors) != 2 {
		t.Fatalf("colliding source cursors: %+v", c.cursors)
	}
	for _, event := range c.pending {
		if event.ContainerName != "c" || event.PanelID != "p" {
			t.Fatal("source id leaked into container ownership")
		}
	}
	c.flush(spool)
	next := New("n", "i", "b", "token", dir, provider)
	next.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20})
	next.refreshSources(context.Background())
	next.readSources()
	if len(next.pending) != 0 {
		t.Fatal("restart replayed already-spooled raw records")
	}
}

func TestRawRotationDrainsPreviousInodeAcrossBatches(t *testing.T) {
	dir := t.TempDir()
	spool := filepath.Join(dir, "access-spool")
	_ = os.MkdirAll(spool, 0700)
	path := filepath.Join(dir, "events.jsonl")
	var body bytes.Buffer
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&body, "{\"log\":\"original-%d\"}\n", i)
	}
	_ = os.WriteFile(path, body.Bytes(), 0600)
	c := New("n", "i", "b", "token", dir, func(context.Context) ([]Source, error) {
		return []Source{{ContainerName: "c", PanelID: "p", Path: path}}, nil
	})
	c.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20})
	c.refreshSources(context.Background())
	c.readSources()
	c.flush(spool)
	_ = os.Rename(path, path+".1")
	_ = os.WriteFile(path, []byte("{\"log\":\"new-inode\"}\n"), 0600)
	c = New("n", "i", "b", "token", dir, func(context.Context) ([]Source, error) {
		return []Source{{ContainerName: "c", PanelID: "p", Path: path}}, nil
	})
	c.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20})
	c.refreshSources(context.Background())
	for i := 0; i < 5; i++ {
		c.readSources()
		c.flush(spool)
	}
	files, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
	seen := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		var b batch
		if err = json.NewDecoder(z).Decode(&b); err != nil {
			t.Fatal(err)
		}
		z.Close()
		for _, event := range b.Events {
			if seen[event.RawDocker] {
				t.Fatal("duplicate original record")
			}
			seen[event.RawDocker] = true
		}
	}
	if len(seen) != 151 || c.sequence != 151 {
		t.Fatalf("rotation lost unread source data: records=%d sequence=%d", len(seen), c.sequence)
	}
}

func TestPrivateSourceCannotFollowAWorkloadSymlink(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	link := filepath.Join(dir, "events.jsonl")
	_ = os.WriteFile(secret, []byte("{\"log\":\"private-host-data\"}\n"), 0600)
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	c := New("n", "i", "b", "token", dir, func(context.Context) ([]Source, error) {
		return []Source{{ID: "c:socket-audit", ContainerName: "c", Path: link}}, nil
	})
	c.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20})
	c.refreshSources(context.Background())
	c.readSources()
	if len(c.pending) != 0 || len(c.Snapshot().IndependentSources) != 0 {
		t.Fatal("private source followed a symlink")
	}
}

func TestInMemoryRawTailDrainsRetainedGenerationBeforeCurrent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	_ = os.WriteFile(path, []byte("{\"log\":\"one\"}\n"), 0600)
	c := New("n", "i", "b", "token", dir, func(context.Context) ([]Source, error) { return []Source{{ContainerName: "c", Path: path}}, nil })
	c.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20})
	c.refreshSources(context.Background())
	c.readSources()
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	_, _ = f.WriteString("{\"log\":\"two\"}\n")
	_ = f.Close()
	_ = os.Rename(path, path+".1")
	_ = os.WriteFile(path, []byte("{\"log\":\"three\"}\n"), 0600)
	c.readSources()
	c.readSources()
	if len(c.pending) != 3 || c.pending[1].RawDocker != "{\"log\":\"two\"}\n" || c.pending[2].RawDocker != "{\"log\":\"three\"}\n" {
		t.Fatal("retained generation was skipped or reordered")
	}
}
