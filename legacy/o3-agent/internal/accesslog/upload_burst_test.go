package accesslog

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
)

func TestRawBacklogBurstIsOrderedBoundedAndStopsOnFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "healthy", true: "failed"}[fail], func(t *testing.T) {
			requests := []uint64{}
			var mu sync.Mutex
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if fail {
					requests = append(requests, 0)
					w.WriteHeader(503)
					return
				}
				z, err := gzip.NewReader(r.Body)
				if err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				defer z.Close()
				var b batch
				if err = json.NewDecoder(z).Decode(&b); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				requests = append(requests, b.LastSequence)
				_ = json.NewEncoder(w).Encode(map[string]any{"ack_sequence": b.LastSequence})
			}))
			defer server.Close()
			c := New("n", "i", "b", "token", t.TempDir(), nil)
			c.UpdateConfig(Config{Enabled: true, RawRecords: true, BatchEvents: 50, MaxSpoolBytes: 16 << 20, UploadURL: server.URL})
			spool := ""
			for i := 0; i < 6; i++ {
				spool = sealTestBatch(t, c)
			}
			c.uploadBurst(context.Background(), spool)
			mu.Lock()
			defer mu.Unlock()
			if len(requests) < 1 || len(requests) > 4 || (fail && len(requests) != 1) {
				t.Fatalf("unexpected burst requests: %v", requests)
			}
			if !fail {
				for i, seq := range requests {
					if seq != uint64(i+1) {
						t.Fatal("reordered raw stream")
					}
				}
			}
			remaining, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
			expected := 6 - len(requests)
			if fail {
				expected = 6
			}
			if len(remaining) != expected {
				t.Fatal("unacknowledged batch discarded")
			}
		})
	}
}
