package accesslog

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPrivateSourceRejectsFIFOWithoutBlockingCollector(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		f, err := openRawSource(path, true)
		if f != nil {
			f.Close()
		}
		done <- err != nil
	}()
	select {
	case rejected := <-done:
		if !rejected {
			t.Fatal("private FIFO admitted")
		}
	case <-time.After(time.Second):
		t.Fatal("private FIFO blocked raw collection")
	}
}
