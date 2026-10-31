package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDeliveryPrunesPartialCommitBeforeRetry(t *testing.T) {
	state := map[string]bool{"existing": true}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Emails  []string `json:"emails"`
			Targets []int64  `json:"inboundIds"`
		}
		json.NewDecoder(r.Body).Decode(&p)
		if len(p.Targets) != 1 {
			t.Error("fanout request must have one target")
		}
		for _, e := range p.Emails {
			if state[e] {
				t.Errorf("replayed committed membership %s", e)
			}
		}
		calls++
		if calls == 1 {
			state[p.Emails[0]] = true
			w.WriteHeader(503)
			w.Write([]byte(`{"success":false}`))
			return
		}
		for _, e := range p.Emails {
			state[e] = true
		}
		w.Write([]byte(`{"success":true,"obj":{"errors":[]}}`))
	}))
	defer server.Close()
	s := synchronizer{config: config{apiBatchSize: 3, retryAttempts: 1, slowThreshold: time.Hour, slowCooldown: time.Millisecond}, api: &apiClient{baseURL: server.URL, client: server.Client()}}
	s.memberships = func(_ context.Context, emails []string, _ int64, _ bool) ([]string, error) {
		var missing []string
		for _, e := range emails {
			if !state[e] {
				missing = append(missing, e)
			}
		}
		return missing, nil
	}
	if err := s.bulkWithRecovery(context.Background(), "attach", []string{"existing", "a", "b"}, []int64{31}, true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !state["a"] || !state["b"] {
		t.Fatalf("calls=%d state=%v", calls, state)
	}
}

func TestDeliverySkipsConvergedAndSplitsTargetBatches(t *testing.T) {
	calls := 0
	state := map[int64]map[string]bool{1: {"a": true, "b": true}, 2: {}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Emails  []string `json:"emails"`
			Targets []int64  `json:"inboundIds"`
		}
		json.NewDecoder(r.Body).Decode(&p)
		if len(p.Emails) > 1 || len(p.Targets) != 1 || p.Targets[0] != 2 {
			t.Errorf("unexpected payload %+v", p)
		}
		for _, e := range p.Emails {
			state[p.Targets[0]][e] = true
		}
		calls++
		w.Write([]byte(`{"success":true}`))
	}))
	defer server.Close()
	s := synchronizer{config: config{apiBatchSize: 1, slowThreshold: time.Hour}, api: &apiClient{baseURL: server.URL, client: server.Client()}}
	s.memberships = func(_ context.Context, emails []string, target int64, _ bool) ([]string, error) {
		var missing []string
		for _, e := range emails {
			if !state[target][e] {
				missing = append(missing, e)
			}
		}
		return missing, nil
	}
	if err := s.bulkWithRecovery(context.Background(), "attach", []string{"a", "b"}, []int64{1, 2}, true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("calls=%d", calls)
	}
}

func TestBulkRecognizesPerItemErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"obj":{"errors":["partial failure"]}}`))
	}))
	defer server.Close()
	c := apiClient{baseURL: server.URL, client: server.Client()}
	if err := c.bulk(context.Background(), "attach", []string{"a"}, []int64{1}); err == nil {
		t.Fatal("partial error accepted")
	}
}

func TestCooldownCanBeCancelledWithoutMutation(t *testing.T) {
	s := synchronizer{config: config{apiBatchSize: 1}}
	s.nextAPIMS.Store(time.Now().Add(time.Minute).UnixMilli())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.bulkWithRecovery(ctx, "attach", []string{"a"}, []int64{1}, true); err != context.Canceled {
		t.Fatalf("got %v", err)
	}
}

func TestSuccessEnvelopeCannotHideMissingMemberships(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"success":true}`)) }))
	defer server.Close()
	s := synchronizer{config: config{apiBatchSize: 1}, api: &apiClient{baseURL: server.URL, client: server.Client()}}
	s.memberships = func(_ context.Context, e []string, _ int64, _ bool) ([]string, error) { return e, nil }
	if err := s.bulkWithRecovery(context.Background(), "attach", []string{"a"}, []int64{1}, true); err == nil {
		t.Fatal("uncommitted success acknowledged")
	}
}

func TestDetachVerifiesRemoval(t *testing.T) {
	present := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/panel/api/clients/bulkDetach" {
			t.Error(r.URL.Path)
		}
		present = false
		w.Write([]byte(`{"success":true}`))
	}))
	defer server.Close()
	s := synchronizer{config: config{apiBatchSize: 1}, api: &apiClient{baseURL: server.URL, client: server.Client()}}
	s.memberships = func(_ context.Context, e []string, _ int64, attached bool) ([]string, error) {
		if attached {
			t.Error("attach flag on detach")
		}
		if present {
			return e, nil
		}
		return nil, nil
	}
	if err := s.bulkWithRecovery(context.Background(), "detach", []string{"a"}, []int64{1}, false); err != nil {
		t.Fatal(err)
	}
}
