package telemetryspool

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestDurableRetryAndRestartSequence(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Fatalf("unexpected authorization header")
		}
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		var payload batch
		if err := json.NewDecoder(reader).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if requests.Add(1) == 1 {
			http.Error(w, "controller promoting", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(ack{AckSequence: payload.Sequence})
	}))
	defer server.Close()

	directory := t.TempDir()
	provider := func(context.Context) (map[string]any, error) {
		return map[string]any{"schema": "compact-snapshot-v1"}, nil
	}
	first := New("zone-a", "instance-a", "boot-a", "secret", directory, provider)
	first.UpdateConfig(Config{UploadURL: server.URL, IntervalSecs: 30, MaxSpoolBytes: 4 << 20})
	first.capture(context.Background())
	first.uploadOldest(context.Background())
	files, _ := filepath.Glob(filepath.Join(directory, "telemetry-spool", "*.json.gz"))
	if len(files) != 1 {
		t.Fatalf("failed upload removed durable batch: %v", files)
	}

	second := New("zone-a", "instance-a", "boot-a", "secret", directory, provider)
	if second.Snapshot().LastSequence != 1 {
		t.Fatalf("sequence was not restored across restart")
	}
	second.uploadOldest(context.Background())
	files, _ = filepath.Glob(filepath.Join(directory, "telemetry-spool", "*.json.gz"))
	if len(files) != 0 {
		t.Fatalf("acknowledged batch was not removed: %v", files)
	}
	data, err := os.ReadFile(filepath.Join(directory, "telemetry-sequence"))
	if err != nil || string(data) != "1\n" {
		t.Fatalf("unexpected durable sequence %q: %v", data, err)
	}
}
