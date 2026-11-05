package freedom

import (
	"context"
	"net"
	"os"
	"sync"
	"time"
)

// Attached to one authenticated writer, never shared between users.
type o3DatagramAudit struct {
	ctx  context.Context
	mu   sync.Mutex
	seen map[string]time.Time
}

func o3NewDatagramAudit(ctx context.Context) *o3DatagramAudit {
	if os.Getenv("XRAY_O3_SOCKET_AUDIT") != "1" {
		return nil
	}
	return &o3DatagramAudit{ctx: ctx, seen: make(map[string]time.Time)}
}

func (a *o3DatagramAudit) sent(local net.Addr, remote net.Addr, err error) {
	if a == nil || err != nil || remote == nil || local == nil {
		return
	}
	l, ok := local.(*net.UDPAddr)
	if !ok {
		return
	}
	r, ok := remote.(*net.UDPAddr)
	if !ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	key := remote.String()
	if previous, exists := a.seen[key]; exists && now.Sub(previous) < 15*time.Second {
		return
	}
	// Bound per-writer bookkeeping. Eviction only adds an evidence record.
	if len(a.seen) >= 256 {
		for key := range a.seen {
			delete(a.seen, key)
			break
		}
	}
	a.seen[key] = now
	addresses := []string{l.IP.String()}
	if l.IP.IsUnspecified() {
		addresses = nil
		rows, e := net.InterfaceAddrs()
		if e != nil {
			return
		}
		for _, row := range rows {
			ip, _, e := net.ParseCIDR(row.String())
			if e == nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				addresses = append(addresses, ip.String())
			}
		}
	}
	if len(addresses) == 0 || len(addresses) > 16 {
		return
	}
	o3WriteSocket(a.ctx, "udp", l.IP.String(), l.Port, r.IP.String(), r.Port, addresses)
}
