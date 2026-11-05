package accesslog

import (
	"context"
	"time"
)

// Sequential ACKs preserve stream order. Bound catch-up work so collection gets
// its next poll promptly; a failed upload stops this burst immediately.
func (c *Collector) uploadBurst(ctx context.Context, spool string) {
	c.mu.RLock()
	raw := c.config.RawRecords
	c.mu.RUnlock()
	if !raw {
		c.uploadOne(ctx, spool)
		return
	}
	started := time.Now()
	for count := 0; count < 4 && ctx.Err() == nil; count++ {
		if !c.uploadOne(ctx, spool) || time.Since(started) >= 250*time.Millisecond {
			return
		}
	}
}
