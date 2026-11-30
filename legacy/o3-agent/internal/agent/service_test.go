package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mehrnet/o3-agent/internal/model"
	"github.com/mehrnet/o3-agent/internal/netopt"
	"github.com/mehrnet/o3-agent/internal/nft"
)

type fakeOptimizer struct {
	ready, reconciled chan struct{}
	once              sync.Once
	snapshot          netopt.Snapshot
}

func TestDataPlaneRepairStatePersistsAcrossAgentRestart(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}
	want := map[string]dataPlaneRepairState{
		"o3-panel-a": {
			ConsecutiveFailures: 1,
			LastRestart:         time.Date(2026, time.October, 24, 10, 0, 0, 0, time.UTC),
			AttemptedGeneration: 42,
			Phase:               "repairing",
		},
	}
	if err := store.SaveDataPlaneRepairs(want); err != nil {
		t.Fatal(err)
	}
	got := map[string]dataPlaneRepairState{}
	if err := store.LoadDataPlaneRepairs(&got); err != nil {
		t.Fatal(err)
	}
	if got["o3-panel-a"].AttemptedGeneration != 42 ||
		!got["o3-panel-a"].LastRestart.Equal(want["o3-panel-a"].LastRestart) {
		t.Fatalf("repair state did not survive restart: %+v", got)
	}
}

func (f *fakeOptimizer) Reconcile(context.Context, string) error {
	f.once.Do(func() { close(f.reconciled) })
	return nil
}
func (f *fakeOptimizer) Run(ctx context.Context)   { <-ctx.Done() }
func (f *fakeOptimizer) Snapshot() netopt.Snapshot { return f.snapshot }
func (f *fakeOptimizer) Ready() <-chan struct{}    { return f.ready }

func TestControllerCIDRAlwaysAllowsLoopback(t *testing.T) {
	s, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret",
		StateDir:     filepath.Join(t.TempDir(), "state"),
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")},
	})
	if err != nil {
		t.Fatal(err)
	}
	requestFrom := func(remote string) int {
		r := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if got := requestFrom("127.0.0.1:12345"); got != http.StatusOK {
		t.Fatalf("loopback status=%d", got)
	}
	if got := requestFrom("198.51.100.1:12345"); got != http.StatusForbidden {
		t.Fatalf("external status=%d", got)
	}
}

func TestDataPlaneWaitsForCriticalNetworkProfile(t *testing.T) {
	s, e := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: t.TempDir(), Listen: "127.0.0.1:0", ApplyEnabled: true, RepairInterval: time.Hour})
	if e != nil {
		t.Fatal(e)
	}
	state := relayState()
	if e = s.store.SaveApplied(model.AppliedState{DesiredState: state}); e != nil {
		t.Fatal(e)
	}
	o := &fakeOptimizer{ready: make(chan struct{}), reconciled: make(chan struct{}), snapshot: netopt.Snapshot{State: "pending", AlgorithmVersion: netopt.AlgorithmVersion}}
	s.optimizer = o
	runner := &fakeNFT{}
	s.nft = runner
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case <-o.reconciled:
	case <-time.After(time.Second):
		t.Fatal("optimizer did not run")
	}
	time.Sleep(50 * time.Millisecond)
	if runner.applyCount() != 0 {
		t.Fatal("routes restored before readiness")
	}
	close(o.ready)
	deadline := time.Now().Add(2 * time.Second)
	for runner.applyCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if runner.applyCount() == 0 {
		t.Fatal("routes not restored after readiness")
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("service did not stop")
	}
}

func TestStatusExposesDynamicNetworkProfile(t *testing.T) {
	s, e := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: t.TempDir()})
	if e != nil {
		t.Fatal(e)
	}
	s.optimizer = &fakeOptimizer{ready: make(chan struct{}), reconciled: make(chan struct{}), snapshot: netopt.Snapshot{State: "deferred", ProfileRevision: "abc123", AlgorithmVersion: netopt.AlgorithmVersion, CriticalReady: true}}
	w := request(t, s.Handler(), http.MethodGet, "/v1/status", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	var p map[string]any
	if e = json.Unmarshal(w.Body.Bytes(), &p); e != nil {
		t.Fatal(e)
	}
	if p["network_optimizer_state"] != "deferred" || p["network_profile_revision"] != "abc123" || p["network_optimizer_critical_ready"] != true {
		t.Fatalf("%#v", p)
	}
	found := false
	for _, c := range p["capabilities"].([]any) {
		if c == "dynamic-net-profile-v1" {
			found = true
		}
	}
	if !found {
		t.Fatal("capability missing")
	}
}

func TestEnforcedIncarnationBlocksMutatingAgentEndpoints(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s.updateIncarnation(incarnationDecision{
		Mode: "enforce", Code: "incarnation_conflict", Accepted: false,
		ActiveBootID: "other-boot", LeaseGeneration: 3, Conflict: true,
	})
	response := request(t, s.Handler(), http.MethodPost, "/v1/plan", "secret", map[string]any{})
	if response.Code != http.StatusLocked {
		t.Fatalf("expected quarantined mutation to be locked, got %d: %s", response.Code, response.Body)
	}
	if !s.incarnationSnapshot().Quarantined || s.dataPlaneAllowed() {
		t.Fatal("conflicting incarnation was not fenced")
	}

	s.updateIncarnation(incarnationDecision{
		Mode: "enforce", Code: "active", Accepted: true,
		BootID: s.identity.BootID, ActiveBootID: s.identity.BootID,
		LeaseGeneration: 4,
	})
	if s.incarnationSnapshot().Quarantined || !s.dataPlaneAllowed() {
		t.Fatal("promoted incarnation remained fenced")
	}
}

func TestApplyRejectedDuringUpgrade(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "upgrade.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: stateDir, ApplyEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := request(t, s.Handler(), http.MethodPut, "/v1/state", "secret", []byte(`{}`))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "upgrade is in progress") {
		t.Fatalf("apply status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestUpgradeURLIsDerivedFromAuthenticatedHeartbeat(t *testing.T) {
	s, err := New(Config{
		NodeID: "node-1", Role: "relay", Token: "secret",
		StateDir:      filepath.Join(t.TempDir(), "state"),
		ControllerURL: "https://o3.example.test/root/agent/heartbeat/node-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	release := strings.Repeat("a", 64)
	got, err := s.upgradeURL(release)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://o3.example.test/root/agent/upgrade/node-1?release=" + release
	if got != want {
		t.Fatalf("upgrade URL=%q want=%q", got, want)
	}
}

func TestUpdateWebhookRequiresAuthenticationAndValidManifest(t *testing.T) {
	s, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret",
		StateDir:      filepath.Join(t.TempDir(), "state"),
		ControllerURL: "https://o3.example.test/root/agent/heartbeat/relay-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := updateRequest{Release: strings.Repeat("a", 64), LauncherSHA256: "bad"}
	if got := request(t, s.Handler(), http.MethodPost, "/v1/update", "", payload); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated update status=%d", got.Code)
	}
	if got := request(t, s.Handler(), http.MethodPost, "/v1/update", "secret", payload); got.Code != http.StatusConflict {
		t.Fatalf("invalid update status=%d body=%s", got.Code, got.Body.String())
	}
}

type fakeNFT struct {
	mu       sync.Mutex
	exists   bool
	script   string
	counters []nft.KernelCounter
	applies  int
}

func (f *fakeNFT) TableExists() bool       { f.mu.Lock(); defer f.mu.Unlock(); return f.exists }
func (f *fakeNFT) MeterTableExists() bool  { f.mu.Lock(); defer f.mu.Unlock(); return f.exists }
func (f *fakeNFT) EdgeTableExists() bool   { f.mu.Lock(); defer f.mu.Unlock(); return f.exists }
func (f *fakeNFT) EdgeSchemaCurrent() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.exists }
func (f *fakeNFT) RoutingMatches([]model.RouteSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.exists {
		return errors.New("routing table missing")
	}
	return nil
}
func (f *fakeNFT) MeterCounters() ([]nft.KernelCounter, error)             { return f.counters, nil }
func (f *fakeNFT) EdgeCounters(context.Context) ([]nft.EdgeCounter, error) { return nil, nil }
func (f *fakeNFT) Apply(script string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script = script
	f.applies++
	f.exists = true
	return nil
}

func (f *fakeNFT) applyCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.applies }

func TestMeteringEndpointAggregatesProtocols(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state")})
	if err != nil {
		t.Fatal(err)
	}
	state := relayState()
	state.Routes[0].PanelID = "premium"
	state.Routes[0].BackendID = "sv1"
	if err := s.store.SaveApplied(model.AppliedState{DesiredState: state}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveMeter(MeterState{PolicyHash: nft.MeterPolicyHash(state.Routes), Epoch: "epoch-1"}); err != nil {
		t.Fatal(err)
	}
	id := nft.MeterGroups(state.Routes)[0].MeterID
	s.nft = &fakeNFT{exists: true, counters: []nft.KernelCounter{
		{Name: "m_" + id + "_tu", Packets: 2, Bytes: 20},
		{Name: "m_" + id + "_uu", Packets: 3, Bytes: 30},
		{Name: "m_" + id + "_td", Packets: 4, Bytes: 40},
		{Name: "m_" + id + "_ud", Packets: 5, Bytes: 50},
	}}
	w := request(t, s.Handler(), "GET", "/v1/metering", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("metering=%d %s", w.Code, w.Body.String())
	}
	var response struct {
		CounterEpoch string         `json:"counter_epoch"`
		Counters     []meterCounter `json:"counters"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.CounterEpoch != "epoch-1" || len(response.Counters) != 1 {
		t.Fatalf("unexpected response: %+v", response)
	}
	got := response.Counters[0]
	if got.ClientToBackendBytes != 50 || got.BackendToClientBytes != 90 || got.ClientToBackendPackets != 5 || got.BackendToClientPackets != 9 || !got.EdgeAccounted {
		t.Fatalf("unexpected aggregate: %+v", got)
	}
	if got.PublicPort != state.Routes[0].PublicPort || got.Protocol != state.Routes[0].Protocol {
		t.Fatalf("missing route identity: %+v", got)
	}
}

func TestCompactSnapshotSeparatesMeterMetadata(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state")})
	if err != nil {
		t.Fatal(err)
	}
	state := relayState()
	state.Routes[0].PanelID = "premium"
	state.Routes[0].BackendID = "sv1"
	if err := s.store.SaveApplied(model.AppliedState{DesiredState: state}); err != nil {
		t.Fatal(err)
	}
	policyHash := nft.MeterPolicyHashForRole(state.Routes, state.Role)
	if err := s.store.SaveMeter(MeterState{PolicyHash: policyHash, Epoch: "epoch-1"}); err != nil {
		t.Fatal(err)
	}
	id := nft.MeterGroupsForRole(state.Routes, state.Role)[0].MeterID
	s.nft = &fakeNFT{exists: true, counters: []nft.KernelCounter{
		{Name: "m_" + id + "_tu", Packets: 2, Bytes: 20},
		{Name: "m_" + id + "_td", Packets: 4, Bytes: 40},
	}}
	w := request(t, s.Handler(), http.MethodGet, "/v1/snapshot", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("snapshot=%d %s", w.Code, w.Body.String())
	}
	var snapshot map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	observability := snapshot["observability"].(map[string]any)
	control := snapshot["control"].(map[string]any)
	if _, exists := control["access_logs"]; !exists {
		t.Fatal("compact snapshot must expose access spool health")
	}
	if _, exists := observability["routes"]; exists {
		t.Fatal("compact snapshot must not contain routes")
	}
	if _, exists := observability["containers"]; exists {
		t.Fatal("compact snapshot must not contain containers")
	}
	counters := snapshot["metering"].(map[string]any)["counters"].([]any)
	if len(counters) != 1 || len(counters[0].([]any)) != 5 {
		t.Fatalf("unexpected compact counters: %#v", counters)
	}
	w = request(t, s.Handler(), http.MethodGet, "/v1/metering/metadata", "secret", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"panel_id":"premium"`) {
		t.Fatalf("metadata=%d %s", w.Code, w.Body.String())
	}
}
func (f *fakeNFT) hasScript() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.script != "" }

func relayState() model.DesiredState {
	return model.DesiredState{Version: 1, Generation: 1, NodeID: "relay-1", Role: "relay", Routes: []model.RouteSpec{{PublicPort: 31583, Protocol: "both", DestinationIP: "192.0.2.5", DestinationPort: 83, Mode: "relay", Scope: "edge", EdgeAccounted: true}}}
}

func waitForJobs(t *testing.T, s *Service) {
	t.Helper()
	done := make(chan struct{})
	go func() { s.jobWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("asynchronous reconciliation did not drain")
	}
}

func request(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var b bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&b).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, &b)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAgentManagementPortIsReported(t *testing.T) {
	s, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret",
		StateDir: filepath.Join(t.TempDir(), "state"), Listen: "0.0.0.0:63003",
	})
	if err != nil {
		t.Fatal(err)
	}
	w := request(t, s.Handler(), http.MethodGet, "/v1/status", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d %s", w.Code, w.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if got := int(payload["management_port"].(float64)); got != 63003 {
		t.Fatalf("management_port=%d", got)
	}
	if !strings.Contains(w.Body.String(), "agent-port-discovery-v1") {
		t.Fatal("port discovery capability is missing")
	}
}

func TestSharedNodeProxyBuffersChunkedUserSnapshots(t *testing.T) {
	const payload = `{"revision":7,"users":[]}`
	forwarded := false
	shared := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = true
		if r.ContentLength != int64(len(payload)) {
			t.Errorf("forwarded Content-Length=%d, want %d", r.ContentLength, len(payload))
		}
		if len(r.TransferEncoding) != 0 {
			t.Errorf("forwarded request retained transfer encoding: %v", r.TransferEncoding)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read forwarded payload: %v", err)
		}
		if string(body) != payload {
			t.Errorf("forwarded payload=%q, want %q", body, payload)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"applied":true}`))
	}))
	defer shared.Close()
	host, portText, err := net.SplitHostPort(strings.TrimPrefix(shared.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	store := Store{Dir: stateDir}
	if err := store.SaveApplied(model.AppliedState{DesiredState: model.DesiredState{
		Containers: []model.ContainerSpec{{Name: "o3-shared-node", IPv4: host}},
		SharedNode: &model.SharedNodeSpec{
			Container: "o3-shared-node", ManagementContainerPort: uint16(port),
			Panels: []model.SharedPanelScope{{PanelID: "netping"}},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	s := &Service{cfg: Config{NodeID: "de3", Token: "agent-token"}, store: store}
	r := httptest.NewRequest(http.MethodPut, "/v1/shared-node/panels/netping/users", strings.NewReader(payload))
	r.ContentLength = -1
	r.TransferEncoding = []string{"chunked"}
	r.Header.Set("Authorization", "Bearer agent-token")
	r.Header.Set("X-O3-Shared-Authorization", "Bearer shared-node-token-12345678901234567890")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("proxy status=%d body=%s", w.Code, w.Body.String())
	}
	if !forwarded {
		t.Fatal("shared-node did not receive the snapshot")
	}
}

func TestAgentUpdateFailureIsPersistedAndReported(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	s, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret", Version: "current-release",
		StateDir: stateDir, Listen: "0.0.0.0:63003",
	})
	if err != nil {
		t.Fatal(err)
	}
	s.updateMu.Lock()
	s.updateState = UpdateState{Pending: true, TargetRelease: "next-release", RequestedAt: "2026-10-18T00:00:00Z"}
	s.updateMu.Unlock()
	s.finishUpdate(errors.New("promotion gate failed"))

	restarted, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret", Version: "current-release",
		StateDir: stateDir, Listen: "0.0.0.0:63003",
	})
	if err != nil {
		t.Fatal(err)
	}
	w := request(t, restarted.Handler(), http.MethodGet, "/v1/status", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d %s", w.Code, w.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["update_pending"] != false || payload["update_error"] != "promotion gate failed" {
		t.Fatalf("unexpected persisted update state: %+v", payload)
	}
	if payload["update_release"] != "next-release" {
		t.Fatalf("update release=%v", payload["update_release"])
	}
}

func TestAgentUpdateCompletesWhenTargetReleaseStarts(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	store := Store{Dir: stateDir}
	if err := store.SaveUpdate(UpdateState{
		Pending: true, TargetRelease: "new-release", RequestedAt: "2026-10-18T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret", Version: "new-release",
		StateDir: stateDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	state := s.updateSnapshot()
	if state.Pending || state.Error != "" || state.FinishedAt == "" {
		t.Fatalf("target release did not complete update state: %+v", state)
	}
}

func TestAgentUpdateSchedulingPersistsExactFailure(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	s, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret", Version: "old-release",
		StateDir: stateDir, ControllerURL: "not-a-controller-url",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.scheduleUpdate(context.Background(), updateRequest{
		Release:        strings.Repeat("a", 64),
		LauncherSHA256: strings.Repeat("b", 64),
	})
	if err == nil || !strings.Contains(err.Error(), "controller URL") {
		t.Fatalf("unexpected scheduling error: %v", err)
	}
	restarted, err := New(Config{
		NodeID: "relay-1", Role: "relay", Token: "secret", Version: "old-release",
		StateDir: stateDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	state := restarted.updateSnapshot()
	if state.Pending || !strings.Contains(state.Error, "controller URL") {
		t.Fatalf("exact scheduling failure was not retained: %+v", state)
	}
}

func TestPlanAndApplyRelay(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state"), ApplyEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeNFT{}
	s.nft = fake
	if w := request(t, s.Handler(), "POST", "/v1/plan", "", relayState()); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized plan=%d", w.Code)
	}
	if w := request(t, s.Handler(), "POST", "/v1/plan", "secret", relayState()); w.Code != http.StatusOK {
		t.Fatalf("plan=%d %s", w.Code, w.Body.String())
	}
	if w := request(t, s.Handler(), "PUT", "/v1/state", "secret", relayState()); w.Code != http.StatusAccepted {
		t.Fatalf("apply=%d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(time.Second)
	for !fake.hasScript() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !fake.hasScript() {
		t.Fatal("nft script was not applied")
	}
	for time.Now().Before(deadline) {
		applied, _ := s.store.Applied()
		if applied.Generation == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	waitForJobs(t, s)
	if w := request(t, s.Handler(), "PUT", "/v1/state", "secret", relayState()); w.Code != http.StatusOK {
		t.Fatalf("idempotent apply=%d", w.Code)
	}
}

func TestInstalledPhysicalAgentAcceptsRelayDesiredState(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "physical", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state"), ApplyEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeNFT{}
	s.nft = fake
	w := request(t, s.Handler(), http.MethodPut, "/v1/state", "secret", relayState())
	if w.Code != http.StatusAccepted {
		t.Fatalf("dynamic role apply=%d %s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(time.Second)
	for !fake.hasScript() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !fake.hasScript() {
		t.Fatal("relay rules were not applied during role transition")
	}
	waitForJobs(t, s)
}

func TestNewGenerationWithIdenticalTopologyOnlyAcknowledges(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state"), ApplyEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeNFT{exists: true}
	s.nft = fake
	old := relayState()
	hash, _ := old.ContentHash()
	if err := s.store.SaveApplied(model.AppliedState{DesiredState: old, Hash: hash, AppliedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveMeter(MeterState{
		PolicyHash: nft.MeterPolicyHashForRole(old.Routes, old.Role), Epoch: "epoch-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveEdge(EdgeState{PolicyHash: nft.EdgePolicyHash(old.Routes)}); err != nil {
		t.Fatal(err)
	}
	next := old
	next.Generation = old.Generation + 1
	w := request(t, s.Handler(), "PUT", "/v1/state", "secret", next)
	if w.Code != http.StatusOK {
		t.Fatalf("apply=%d %s", w.Code, w.Body.String())
	}
	if fake.applyCount() != 0 {
		t.Fatal("identical topology touched nftables")
	}
	applied, _ := s.store.Applied()
	if applied.Generation != next.Generation {
		t.Fatalf("generation=%d want %d", applied.Generation, next.Generation)
	}
}

func TestIdenticalStateRepairsMissingRuntime(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state"), ApplyEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeNFT{}
	s.nft = fake
	state := relayState()
	hash, _ := state.ContentHash()
	if err := s.store.SaveApplied(model.AppliedState{DesiredState: state, Hash: hash, AppliedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	w := request(t, s.Handler(), http.MethodPut, "/v1/state", "secret", state)
	if w.Code != http.StatusAccepted {
		t.Fatalf("repair status=%d body=%s", w.Code, w.Body.String())
	}
	deadline := time.Now().Add(time.Second)
	for fake.applyCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if fake.applyCount() == 0 {
		t.Fatal("missing runtime was not repaired")
	}
	// nftables is applied before meter/edge state and the durable applied-state
	// acknowledgement. Wait for the whole asynchronous reconciliation rather
	// than racing TempDir cleanup against its atomic state writes.
	waitForJobs(t, s)
}

func TestVerifiedStatusReportsRuntimeHealth(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state")})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	state := relayState()
	state.Routes[0].DestinationIP = "127.0.0.1"
	state.Routes[0].DestinationPort = uint16(listener.Addr().(*net.TCPAddr).Port)
	hash, _ := state.ContentHash()
	if err := s.store.SaveApplied(model.AppliedState{DesiredState: state, Hash: hash, AppliedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveMeter(MeterState{
		PolicyHash: nft.MeterPolicyHashForRole(state.Routes, state.Role), Epoch: "epoch-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SaveEdge(EdgeState{PolicyHash: nft.EdgePolicyHash(state.Routes)}); err != nil {
		t.Fatal(err)
	}
	s.nft = &fakeNFT{exists: true}
	w := request(t, s.Handler(), http.MethodGet, "/v1/status?verify_runtime=1", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var value map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if value["runtime_verified"] != true || value["runtime_healthy"] != true {
		t.Fatalf("runtime is not healthy: %+v", value)
	}
}

func TestVerifyLocalDataPlaneChecksCustomerListeners(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	healthy := verifyLocalDataPlane(context.Background(), []model.RouteSpec{{
		Mode: "local", Scope: "edge", Protocol: "tcp", PanelID: "sanly",
		DestinationIP: "127.0.0.1", DestinationPort: port,
	}})
	if !healthy.Healthy || !healthy.Complete || healthy.Expected != 1 ||
		healthy.Completed != 1 || healthy.Checked != 1 || len(healthy.Failures) != 0 {
		t.Fatalf("expected live listener to pass: %#v", healthy)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	failed := verifyLocalDataPlane(context.Background(), []model.RouteSpec{{
		Mode: "local", Scope: "edge", Protocol: "both", PanelID: "sanly",
		DestinationIP: "127.0.0.1", DestinationPort: port,
	}})
	if failed.Healthy || !failed.Complete || failed.Expected != 1 ||
		failed.Completed != 1 || failed.Checked != 1 || len(failed.Failures) != 1 ||
		len(failed.FailedPanels) != 1 || failed.FailedPanels[0] != "sanly" ||
		len(failed.FailedBackends) != 1 || failed.FailedBackends[0] != "127.0.0.1" {
		t.Fatalf("expected closed listener to fail: %#v", failed)
	}
	containers := failedDataPlaneContainers(failed, []model.ContainerSpec{
		{Name: "sanly-core", PanelID: "sanly", IPv4: "127.0.0.1"},
		{Name: "unrelated", PanelID: "aex", IPv4: "127.0.0.2"},
	})
	if len(containers) != 1 || containers[0].Name != "sanly-core" {
		t.Fatalf("failed listener mapped to wrong containers: %#v", containers)
	}
}

func TestObservabilityRelayIsAuthenticatedAndReportsAppliedState(t *testing.T) {
	s, err := New(Config{NodeID: "relay-1", Role: "relay", Token: "secret", StateDir: filepath.Join(t.TempDir(), "state")})
	if err != nil {
		t.Fatal(err)
	}
	appliedAt := time.Date(2026, time.October, 6, 12, 0, 0, 0, time.UTC)
	state := relayState()
	state.Routes[0].PanelID = "panel-5"
	state.Routes[0].InboundID = "83"
	if err := s.store.SaveApplied(model.AppliedState{DesiredState: state, Hash: "state-hash", AppliedAt: appliedAt}); err != nil {
		t.Fatal(err)
	}

	if w := request(t, s.Handler(), "GET", "/v1/observability", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized observability=%d", w.Code)
	}
	w := request(t, s.Handler(), "GET", "/v1/observability", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("observability=%d %s", w.Code, w.Body.String())
	}
	var response observabilityResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Identity.Generation != 1 || response.Identity.Hash != "state-hash" || response.Identity.Role != "relay" {
		t.Fatalf("unexpected identity: %+v", response.Identity)
	}
	if len(response.Containers) != 0 || response.Counts.DesiredContainers != 0 {
		t.Fatalf("relay unexpectedly reported containers: %+v", response)
	}
	if response.Counts.Routes != 1 || len(response.Routes) != 1 {
		t.Fatalf("unexpected route count: %+v", response.Counts)
	}
	if response.Host.SampledAt.IsZero() || response.Host.MemoryTotalBytes == nil {
		t.Fatalf("host telemetry missing from observability: %+v", response.Host)
	}
	route := response.Routes[0]
	if route.PublicPort != 31583 || route.PanelID != "panel-5" || route.InboundID != "83" || route.DestinationContainer != "" {
		t.Fatalf("unexpected route: %+v", route)
	}
}

func TestRelayHealthChecksUpstreamCustomerListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	routes := []model.RouteSpec{{Mode: "relay", Scope: "hop", Protocol: "both", PanelID: "p", DestinationIP: "127.0.0.1", DestinationPort: port}}
	live := verifyLocalDataPlane(context.Background(), routes, true)
	if !live.Healthy || live.Expected != 1 || live.Completed != 1 {
		t.Fatalf("live upstream rejected: %+v", live)
	}
	listener.Close()
	physical := verifyLocalDataPlane(context.Background(), routes)
	if !physical.Healthy || physical.Expected != 0 {
		t.Fatalf("remote administrative forwarding changed physical listener health: %+v", physical)
	}
	failed := verifyLocalDataPlane(context.Background(), routes, true)
	if failed.Healthy || len(failed.Failures) != 1 {
		t.Fatalf("closed upstream accepted: %+v", failed)
	}
}
