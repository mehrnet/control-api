package freedom

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
)

type o3TestConn struct{ net.Conn }

func (o3TestConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("172.31.0.2"), Port: 12345}
}
func (o3TestConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP("1.1.1.1"), Port: 443} }

func TestO3FileCaptureWithoutEnvironmentOrStderr(t *testing.T) {
	t.Setenv("XRAY_O3_SOCKET_AUDIT", "")
	previous := o3AuditDirectory
	o3AuditDirectory = t.TempDir()
	defer func() {
		if o3AuditFile != nil {
			o3AuditFile.Close()
			o3AuditFile = nil
		}
		o3AuditDirectory = previous
	}()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = null
	defer func() { os.Stderr = stderr; null.Close() }()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "test", User: &protocol.MemoryUser{Email: "test@example.invalid"}})
	o3AuditSocket(ctx, o3TestConn{})
	udp := o3NewDatagramAudit(ctx)
	if udp == nil {
		t.Fatal("stripped environment disabled UDP capture")
	}
	udp.sent(&net.UDPAddr{IP: net.ParseIP("172.31.0.2"), Port: 12345}, &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}, nil)
	done := make(chan struct{})
	o3AuditQueue <- o3QueuedAudit{done: done}
	<-done
	raw, err := os.ReadFile(filepath.Join(o3AuditDirectory, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	protocols := map[string]bool{}
	for n := 0; n < 2; n++ {
		var wrapper map[string]string
		if err = decoder.Decode(&wrapper); err != nil {
			t.Fatal(err)
		}
		var record map[string]any
		if err = json.Unmarshal([]byte(wrapper["log"][10:]), &record); err != nil {
			t.Fatal(err)
		}
		if record["user_key"] != "test@example.invalid" || record["local_port"] != float64(12345) {
			t.Fatalf("incorrect metadata: %v", record)
		}
		protocols[record["network"].(string)] = true
	}
	if !protocols["tcp"] || !protocols["udp"] {
		t.Fatal("missing transport evidence")
	}

}

func TestO3SinkRotationIsBounded(t *testing.T) {
	previous, limit := o3AuditDirectory, o3AuditMaxBytes
	o3AuditDirectory = t.TempDir()
	o3AuditMaxBytes = 512
	defer func() {
		if o3AuditFile != nil {
			o3AuditFile.Close()
			o3AuditFile = nil
		}
		o3AuditDirectory = previous
		o3AuditMaxBytes = limit
	}()
	for n := 0; n < 50; n++ {
		o3EmitSocket([]byte(`{"user_key":"test@example.invalid"}`))
	}
	entries, err := os.ReadDir(o3AuditDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("unbounded sink entries: %d", len(entries))
	}
	for _, entry := range entries {
		info, _ := entry.Info()
		if info.Size() > 512 {
			t.Fatal("rotation exceeded bound")
		}
	}
}

func TestO3SinkFailureDoesNotPanicAndCanRecover(t *testing.T) {
	previous := o3AuditDirectory
	o3AuditDirectory = t.TempDir()
	defer func() {
		if o3AuditFile != nil {
			o3AuditFile.Close()
			o3AuditFile = nil
		}
		o3AuditDirectory = previous
	}()
	path := filepath.Join(o3AuditDirectory, "events.jsonl")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	o3EmitSocket([]byte(`{"user_key":"test@example.invalid"}`))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	o3EmitSocket([]byte(`{"user_key":"test@example.invalid"}`))
	if raw, err := os.ReadFile(path); err != nil || len(raw) == 0 {
		t.Fatal("capture did not recover")
	}
}

func TestO3QueueDoesNotBlockBehindSlowSinkAndReportsDrops(t *testing.T) {
	previous := o3AuditDirectory
	o3AuditDirectory = t.TempDir()
	defer func() {
		if o3AuditFile != nil {
			o3AuditFile.Close()
			o3AuditFile = nil
		}
		o3AuditDirectory = previous
	}()
	o3StartAuditQueue()
	o3AuditMu.Lock()
	for n := 0; n < cap(o3AuditQueue)+10; n++ {
		o3QueueSocket([]byte(`{"user_key":"test@example.invalid"}`))
	}
	o3AuditMu.Unlock()
	done := make(chan struct{})
	o3AuditQueue <- o3QueuedAudit{done: done}
	<-done
	raw, err := os.ReadFile(filepath.Join(o3AuditDirectory, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("O3_CAPTURE_GAP ")) {
		t.Fatal("metadata loss was hidden")
	}
}

func TestO3CaptureErrorSurvivesClosedSupervisorStderr(t *testing.T) {
	if os.Getenv("O3_TEST_CLOSED_STDERR") == "1" {
		o3AuditDirectory = os.Getenv("O3_TEST_SINK_ROOT")
		if err := os.Mkdir(filepath.Join(o3AuditDirectory, "events.jsonl"), 0700); err != nil {
			os.Exit(2)
		}
		o3EmitSocket([]byte(`{"user_key":"test@example.invalid"}`))
		os.Exit(0)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	defer writer.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestO3CaptureErrorSurvivesClosedSupervisorStderr$")
	cmd.Env = append(os.Environ(), "O3_TEST_CLOSED_STDERR=1", "O3_TEST_SINK_ROOT="+t.TempDir())
	cmd.Stderr = writer
	if err := cmd.Run(); err != nil {
		t.Fatalf("metadata capture terminated the process: %v", err)
	}
}
