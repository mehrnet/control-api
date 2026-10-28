package agent

import (
	"testing"
	"time"
)

func TestNewIncarnationIDHasTimestampAndEntropy(t *testing.T) {
	value, err := newIncarnationID(time.UnixMilli(1_728_900_000_123))
	if err != nil {
		t.Fatal(err)
	}
	if !incarnationIDPattern.MatchString(value) {
		t.Fatalf("invalid incarnation ID %q", value)
	}
}

func TestAgentIncarnationPersistsWithinKernelBoot(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	first, err := loadAgentIdentity(store, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadAgentIdentity(store, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if first.BootID != second.BootID || first.InstanceID != second.InstanceID {
		t.Fatalf("identity changed across service restart: %#v %#v", first, second)
	}
	if first.KernelBootID == "" {
		t.Fatal("kernel boot ID is missing")
	}
}
