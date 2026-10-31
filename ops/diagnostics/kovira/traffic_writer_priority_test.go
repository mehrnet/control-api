package service

import "testing"

func TestTrafficWriterBoundedInteractivePriority(t *testing.T) {
	background := &trafficWriteRequest{}
	first := &trafficWriteRequest{interactive: true}
	second := &trafficWriteRequest{interactive: true}
	pending := []*trafficWriteRequest{background, first, second}
	if got := nextTrafficWrite(pending, 0); got != 1 {
		t.Fatalf("interactive must pass accounting backlog: %d", got)
	}
	if got := nextTrafficWrite(pending, 64); got != 0 {
		t.Fatalf("accounting must run after bounded burst: %d", got)
	}
	if got := nextTrafficWrite([]*trafficWriteRequest{first, second}, 64); got != 0 {
		t.Fatalf("preserve interactive FIFO when no accounting waits: %d", got)
	}
}
