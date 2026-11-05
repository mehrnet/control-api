package freedom

import (
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type o3QueuedAudit struct {
	data []byte
	done chan struct{}
}

var o3AuditQueue chan o3QueuedAudit
var o3AuditQueueOnce sync.Once
var o3AuditDropped atomic.Uint64

func o3StartAuditQueue() {
	o3AuditQueueOnce.Do(func() {
		o3AuditQueue = make(chan o3QueuedAudit, 4096)
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case record := <-o3AuditQueue:
					o3FlushAuditGap()
					if record.data != nil && !o3EmitSocket(record.data) {
						o3AuditDropped.Add(1)
					}
					if record.done != nil {
						close(record.done)
					}
				case <-ticker.C:
					o3FlushAuditGap()
				}
			}
		}()
	})
}

func o3QueueSocket(data []byte) {
	o3StartAuditQueue()
	if len(data) > 8192 {
		o3AuditDropped.Add(1)
		return
	}
	select {
	case o3AuditQueue <- o3QueuedAudit{data: data}:
	default:
		o3AuditDropped.Add(1)
	}
}

func o3FlushAuditGap() {
	n := o3AuditDropped.Swap(0)
	if n == 0 {
		return
	}
	row, _ := json.Marshal(map[string]any{"version": 1, "kind": "xray_capture_gap", "count": n,
		"observed_at_ms": time.Now().UnixMilli(), "pid": os.Getpid(), "process_started": o3ProcessStarted})
	if !o3EmitRecord("O3_CAPTURE_GAP ", row) {
		o3AuditDropped.Add(n)
	}
}
