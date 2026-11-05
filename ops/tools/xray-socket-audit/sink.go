package freedom

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// A private per-worker bind mount explicitly enables capture even when a native
// supervisor replaces the child environment or redirects its standard streams.
var o3AuditDirectory = "/run/o3-socket-audit"
var o3AuditMaxBytes int64 = 32 << 20
var o3AuditFile *os.File
var o3AuditSize int64
var o3AuditLastError time.Time

func o3AuditEnabled() bool {
	if os.Getenv("XRAY_O3_SOCKET_AUDIT") == "1" {
		return true
	}
	info, err := os.Stat(o3AuditDirectory)
	return err == nil && info.IsDir()
}

func o3EmitSocket(data []byte) bool { return o3EmitRecord("O3_SOCKET ", data) }

// One asynchronous writer; capture errors must never terminate proxy service.
func o3EmitRecord(prefix string, data []byte) bool {
	o3AuditMu.Lock()
	defer o3AuditMu.Unlock()
	info, err := os.Stat(o3AuditDirectory)
	if err != nil || !info.IsDir() {
		message := []byte(prefix + string(data) + "\n")
		n, writeErr := syscall.Write(int(os.Stderr.Fd()), message)
		return writeErr == nil && n == len(message)
	}
	line, err := json.Marshal(map[string]string{"log": prefix + string(data), "time": time.Now().UTC().Format(time.RFC3339Nano)})
	if err == nil {
		err = o3AppendSocket(append(line, '\n'))
	}
	if err != nil && time.Since(o3AuditLastError) >= 30*time.Second {
		o3AuditLastError = time.Now()
		// Raw syscall avoids os.File's fatal SIGPIPE behavior if a native
		// supervisor has closed its stderr reader.
		_, _ = syscall.Write(int(os.Stderr.Fd()), []byte(fmt.Sprintln("O3_SOCKET_CAPTURE_ERROR:", err)))
	}
	return err == nil
}

func o3AppendSocket(line []byte) error {
	if int64(len(line)) > o3AuditMaxBytes {
		return fmt.Errorf("metadata record exceeds capture bound")
	}
	path := filepath.Join(o3AuditDirectory, "events.jsonl")
	if o3AuditFile == nil {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return err
		}
		o3AuditFile = file
		o3AuditSize = info.Size()
	}
	if o3AuditSize+int64(len(line)) > o3AuditMaxBytes {
		if err := o3AuditFile.Sync(); err != nil {
			return err
		}
		if err := o3AuditFile.Close(); err != nil {
			o3AuditFile = nil
			return err
		}
		o3AuditFile = nil
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
		return o3AppendSocket(line)
	}
	n, err := o3AuditFile.Write(line)
	o3AuditSize += int64(n)
	if err != nil {
		// Each registered worker owns one core and one private sink. Remove a
		// partial trailing record so a disk error cannot poison subsequent batches.
		_ = o3AuditFile.Truncate(o3AuditSize - int64(n))
		_ = o3AuditFile.Close()
		o3AuditFile = nil
	}
	return err
}
