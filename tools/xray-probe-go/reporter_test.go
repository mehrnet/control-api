package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSpoolSnapshotAndEvictionAccounting(t *testing.T) {
	directory := t.TempDir()
	options := reporterOptions{SpoolDir: directory, SpoolBytes: 12}
	old := filepath.Join(directory, "00000000000000000001-a.json")
	newer := filepath.Join(directory, "00000000000000000002-b.json")
	if err := os.WriteFile(old, []byte("12345678"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte("abcdefgh"), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(old, stamp, stamp); err != nil {
		t.Fatal(err)
	}

	enforceSpoolLimit(options)
	snapshot := spoolSnapshot(options)

	if snapshot["queued_reports"] != int64(1) {
		t.Fatalf("queued_reports=%v", snapshot["queued_reports"])
	}
	if snapshot["queued_bytes"] != int64(8) {
		t.Fatalf("queued_bytes=%v", snapshot["queued_bytes"])
	}
	if snapshot["evicted_total"] != int64(1) {
		t.Fatalf("evicted_total=%v", snapshot["evicted_total"])
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("oldest entry was not evicted: %v", err)
	}
}

func TestSpoolDeliveryStateSurvivesReload(t *testing.T) {
	options := reporterOptions{SpoolDir: t.TempDir(), SpoolBytes: 16 << 20}
	value := spoolDeliveryState{
		ReplayedTotal: 9, ConsecutiveDeliveryFailures: 3,
		LastReplayAtMS: 1234, LastDeliveryFailureAtMS: 5678,
	}
	saveSpoolDeliveryState(options, value)

	loaded := loadSpoolDeliveryState(options)
	if loaded.ReplayedTotal != 9 || loaded.ConsecutiveDeliveryFailures != 3 {
		t.Fatalf("unexpected state: %+v", loaded)
	}
}
