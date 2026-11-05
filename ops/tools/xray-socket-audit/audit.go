package freedom

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/session"
)

var o3AuditMu sync.Mutex

// Metadata only. One record per authenticated TCP socket; never payloads or credentials.
func o3AuditSocket(ctx context.Context, conn net.Conn) {
	if os.Getenv("XRAY_O3_SOCKET_AUDIT") != "1" {
		return
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Email == "" {
		return
	}
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return
	} // Shared UDP packet sockets require a separate per-datagram hook.
	remote, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	row := map[string]any{"version": 1, "kind": "xray_socket_open", "user_key": inbound.User.Email,
		"session_id": uint32(xctx.IDFromContext(ctx)), "pid": os.Getpid(), "process_started": o3ProcessStarted,
		"observed_at_ms": time.Now().UnixMilli(), "network": "tcp", "inbound_tag": inbound.Tag,
		"local_ip": local.IP.String(), "local_port": local.Port, "destination": remote.IP.String(), "destination_port": remote.Port}
	data, err := json.Marshal(row)
	if err != nil {
		return
	}
	o3AuditMu.Lock()
	defer o3AuditMu.Unlock()
	// Dedicated JSON on stderr survives panel logger configuration and is archived verbatim.
	fmt.Fprintln(os.Stderr, "O3_SOCKET "+string(data))
}

var o3ProcessStarted = time.Now().UnixNano()
