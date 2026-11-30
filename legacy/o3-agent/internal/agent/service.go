package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mehrnet/o3-agent/internal/accesslog"
	"github.com/mehrnet/o3-agent/internal/hostmetrics"
	"github.com/mehrnet/o3-agent/internal/model"
	"github.com/mehrnet/o3-agent/internal/netopt"
	"github.com/mehrnet/o3-agent/internal/nft"
	dockerruntime "github.com/mehrnet/o3-agent/internal/runtime"
	"github.com/mehrnet/o3-agent/internal/telemetryspool"
)

type Config struct {
	NodeID           string
	Role             string
	Listen           string
	Token            string
	StateDir         string
	ApplyEnabled     bool
	Concurrency      int
	ContainerStagger time.Duration
	Version          string
	AllowedCIDRs     []netip.Prefix
	ControllerURL    string
	DrainTimeout     time.Duration
	RepairInterval   time.Duration
	ProfileInterval  time.Duration
}

type networkOptimizer interface {
	Reconcile(context.Context, string) error
	Run(context.Context)
	Snapshot() netopt.Snapshot
	Ready() <-chan struct{}
}

type Service struct {
	cfg               Config
	store             Store
	docker            dockerruntime.Docker
	nft               nft.Runner
	host              *hostmetrics.Sampler
	mu                sync.Mutex
	started           time.Time
	statusMu          sync.RWMutex
	lastError         string
	meterError        string
	heartbeatError    string
	lastHeartbeatAt   time.Time
	reconciling       bool
	pendingGeneration uint64
	identity          AgentIdentity
	observationMu     sync.Mutex
	observation       observabilityResponse
	observationAt     time.Time
	observationError  string
	jobWG             sync.WaitGroup
	backgroundWG      sync.WaitGroup
	runCtx            context.Context
	runCancel         context.CancelFunc
	shuttingDown      bool
	updateMu          sync.Mutex
	updateState       UpdateState
	access            *accesslog.Collector
	telemetry         *telemetryspool.Collector
	optimizer         networkOptimizer
	incarnationMu     sync.RWMutex
	incarnation       IncarnationState
	dataPlaneMu       sync.Mutex
	dataPlaneStarted  bool
	dataPlaneRepairs  map[string]dataPlaneRepairState
	repairMu          sync.Mutex
	repairEvents      []dataPlaneRepairEvent
}

type dataPlaneRepairState struct {
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastRestart         time.Time `json:"last_restart,omitempty"`
	AttemptedGeneration uint64    `json:"attempted_generation,omitempty"`
	Phase               string    `json:"phase,omitempty"`
	Error               string    `json:"error,omitempty"`
}

type dataPlaneRepairEvent struct {
	Phase      string    `json:"phase"`
	Generation uint64    `json:"generation"`
	Container  string    `json:"container"`
	PanelID    string    `json:"panel_id,omitempty"`
	Error      string    `json:"error,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

func (s *Service) recordRepairEvent(phase string, generation uint64,
	container, panelID, detail string) {
	s.repairMu.Lock()
	defer s.repairMu.Unlock()
	s.repairEvents = append(s.repairEvents, dataPlaneRepairEvent{
		Phase: phase, Generation: generation, Container: container,
		PanelID: panelID, Error: detail, ObservedAt: time.Now().UTC(),
	})
	if len(s.repairEvents) > 24 {
		s.repairEvents = append([]dataPlaneRepairEvent(nil), s.repairEvents[len(s.repairEvents)-24:]...)
	}
}

func (s *Service) repairEventSnapshot() []dataPlaneRepairEvent {
	s.repairMu.Lock()
	defer s.repairMu.Unlock()
	return append([]dataPlaneRepairEvent(nil), s.repairEvents...)
}

type Plan struct {
	Generation    uint64                 `json:"generation"`
	Hash          string                 `json:"hash"`
	Stale         bool                   `json:"stale"`
	Noop          bool                   `json:"noop"`
	Repair        bool                   `json:"repair,omitempty"`
	RouteRepair   bool                   `json:"route_repair,omitempty"`
	RepairReasons []string               `json:"repair_reasons,omitempty"`
	Containers    []dockerruntime.Action `json:"containers"`
	RouteCount    int                    `json:"route_count"`
	NFTScript     string                 `json:"nft_script"`
}

type observabilityIdentity struct {
	Version    int       `json:"version"`
	Generation uint64    `json:"generation"`
	NodeID     string    `json:"node_id"`
	Role       string    `json:"role"`
	Hash       string    `json:"hash"`
	AppliedAt  time.Time `json:"applied_at"`
}

type observabilityRoute struct {
	PublicPort           uint16 `json:"public_port"`
	Protocol             string `json:"protocol"`
	DestinationIP        string `json:"destination_ip"`
	DestinationPort      uint16 `json:"destination_port"`
	DestinationContainer string `json:"destination_container,omitempty"`
	Mode                 string `json:"mode"`
	PanelID              string `json:"panel_id,omitempty"`
	InboundID            string `json:"inbound_id,omitempty"`
}

type observabilityCounts struct {
	DesiredContainers   int `json:"desired_containers"`
	RunningContainers   int `json:"running_containers"`
	HealthyContainers   int `json:"healthy_containers"`
	UnhealthyContainers int `json:"unhealthy_containers"`
	MissingContainers   int `json:"missing_containers"`
	Routes              int `json:"routes"`
}

type observabilityResponse struct {
	Identity         observabilityIdentity                `json:"identity"`
	Host             hostmetrics.Snapshot                 `json:"host"`
	Counts           observabilityCounts                  `json:"counts"`
	Containers       []dockerruntime.ContainerObservation `json:"containers"`
	Routes           []observabilityRoute                 `json:"routes"`
	NetworkOptimizer netopt.Snapshot                      `json:"network_optimizer"`
}

type dataPlaneCheck struct {
	Expected       int      `json:"expected"`
	Completed      int      `json:"completed"`
	Complete       bool     `json:"complete"`
	Checked        int      `json:"checked"`
	Healthy        bool     `json:"healthy"`
	Failures       []string `json:"failures,omitempty"`
	FailedPanels   []string `json:"failed_panels,omitempty"`
	FailedBackends []string `json:"failed_backends,omitempty"`
}

// verifyLocalDataPlane proves that customer TCP routes terminate at a live
// listener inside the intended container. Container/node-daemon health alone
// is insufficient: a panel can report a node connected while Xray failed to
// start, which previously left the agent looking healthy during an outage.
func verifyLocalDataPlane(ctx context.Context, routes []model.RouteSpec, includeRelay ...bool) dataPlaneCheck {
	relay := len(includeRelay) > 0 && includeRelay[0]
	type endpoint struct{ address, panel, backend string }
	unique := map[string]endpoint{}
	for _, route := range routes {
		if (route.Mode != "local" && !(relay && route.Mode == "relay")) || route.Scope == "management" ||
			(route.Protocol != "tcp" && route.Protocol != "both") {
			continue
		}
		address := net.JoinHostPort(route.DestinationIP, strconv.Itoa(int(route.DestinationPort)))
		unique[address] = endpoint{
			address: address, panel: route.PanelID, backend: route.DestinationIP,
		}
	}
	result := dataPlaneCheck{Expected: len(unique), Healthy: true}
	if len(unique) == 0 {
		result.Complete = true
		return result
	}
	budget, dialTimeout, concurrency := 4*time.Second, 350*time.Millisecond, 16
	if relay {
		budget, dialTimeout, concurrency = 8*time.Second, 1500*time.Millisecond, 4
	}
	checkCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	jobs := make(chan endpoint)
	var mu sync.Mutex
	failedPanels := map[string]bool{}
	failedBackends := map[string]bool{}
	workers := concurrency
	if len(unique) < workers {
		workers = len(unique)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := net.Dialer{Timeout: dialTimeout}
			for target := range jobs {
				conn, err := dialer.DialContext(checkCtx, "tcp", target.address)
				mu.Lock()
				result.Completed++
				result.Checked++
				if err == nil {
					conn.Close()
					mu.Unlock()
					continue
				}
				result.Healthy = false
				if len(result.Failures) < 24 {
					result.Failures = append(result.Failures, target.address)
				}
				if target.panel != "" {
					failedPanels[target.panel] = true
				}
				if target.backend != "" {
					failedBackends[target.backend] = true
				}
				mu.Unlock()
			}
		}()
	}
dispatch:
	for _, target := range unique {
		select {
		case jobs <- target:
		case <-checkCtx.Done():
			break dispatch
		}
	}
	close(jobs)
	wg.Wait()
	result.Complete = result.Completed == result.Expected
	if !result.Complete {
		result.Healthy = false
		result.Failures = append(result.Failures,
			fmt.Sprintf("verification-incomplete:%d/%d", result.Completed, result.Expected))
	}
	for panel := range failedPanels {
		result.FailedPanels = append(result.FailedPanels, panel)
	}
	for backend := range failedBackends {
		result.FailedBackends = append(result.FailedBackends, backend)
	}
	sort.Strings(result.Failures)
	sort.Strings(result.FailedPanels)
	sort.Strings(result.FailedBackends)
	return result
}

type panelResourceSummary struct {
	PanelID          string  `json:"panel_id"`
	Containers       int     `json:"containers"`
	Running          int     `json:"running"`
	Healthy          int     `json:"healthy"`
	Missing          int     `json:"missing"`
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryUsageBytes uint64  `json:"memory_usage_bytes"`
	MemoryLimitBytes uint64  `json:"memory_limit_bytes"`
}

func New(cfg Config) (*Service, error) {
	if cfg.NodeID == "" || cfg.Token == "" {
		return nil, errors.New("node ID and API token are required")
	}
	if cfg.Role != "physical" && cfg.Role != "relay" && cfg.Role != "auto" {
		return nil, fmt.Errorf("invalid role %q", cfg.Role)
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/o3-agent"
	}
	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0:63003"
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = 75 * time.Second
	}
	if cfg.RepairInterval <= 0 {
		cfg.RepairInterval = 60 * time.Second
	}
	if cfg.ProfileInterval <= 0 {
		cfg.ProfileInterval = 5 * time.Minute
	}
	host := hostmetrics.New()
	host.Sample()
	store := Store{Dir: cfg.StateDir}
	identity, err := loadAgentIdentity(store, cfg.NodeID)
	if err != nil {
		return nil, fmt.Errorf("load agent identity: %w", err)
	}
	repairState := map[string]dataPlaneRepairState{}
	if err := store.LoadDataPlaneRepairs(&repairState); err != nil {
		return nil, fmt.Errorf("load durable data-plane repair state: %w", err)
	}
	service := &Service{cfg: cfg, store: store, identity: identity, docker: dockerruntime.Docker{Concurrency: cfg.Concurrency, Timeout: 45 * time.Second, Stagger: cfg.ContainerStagger}, nft: nft.CommandRunner{}, host: host, started: time.Now(), dataPlaneRepairs: repairState}
	if err := store.LoadUpdate(&service.updateState); err != nil {
		return nil, fmt.Errorf("load update state: %w", err)
	}
	if service.updateState.Pending && service.updateState.TargetRelease == cfg.Version {
		service.updateState.Pending = false
		service.updateState.Error = ""
		service.updateState.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
		if err := store.SaveUpdate(service.updateState); err != nil {
			return nil, fmt.Errorf("complete update state: %w", err)
		}
	}
	if err := store.LoadIncarnation(&service.incarnation); err != nil {
		return nil, fmt.Errorf("load incarnation state: %w", err)
	}
	if service.incarnation.Mode == "" {
		service.incarnation = IncarnationState{Mode: "observe", State: "unclaimed", BootID: identity.BootID}
	}
	if service.incarnation.BootID != identity.BootID {
		service.incarnation.BootID = identity.BootID
		service.incarnation.State = "unclaimed"
		service.incarnation.Quarantined = service.incarnation.Mode == "enforce"
		service.incarnation.ActiveBootID = ""
		service.incarnation.LeaseGeneration = 0
	}
	service.optimizer = netopt.New(netopt.NewLinuxIO(cfg.StateDir), store, cfg.ProfileInterval)
	service.access = accesslog.NewWithKernelBootID(
		cfg.NodeID, identity.InstanceID, identity.BootID, identity.KernelBootID, cfg.Token, cfg.StateDir,
		service.accessSources,
	)
	service.access.SetEdgeProvider(service.edgeSamples)
	service.telemetry = telemetryspool.NewWithKernelBootID(
		cfg.NodeID, identity.InstanceID, identity.BootID, identity.KernelBootID, cfg.Token, cfg.StateDir,
		func(ctx context.Context) (map[string]any, error) {
			return service.buildSnapshot(ctx, false)
		},
	)
	service.access.SetLeaseGeneration(service.incarnation.LeaseGeneration)
	service.telemetry.SetLeaseGeneration(service.incarnation.LeaseGeneration)
	return service, nil
}

func (s *Service) edgeSamples(ctx context.Context) ([]accesslog.EdgeSample, error) {
	applied, err := s.store.Applied()
	if err != nil || applied.Generation == 0 {
		return nil, err
	}
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	counters, err := s.nft.EdgeCounters(readCtx)
	if err != nil {
		return nil, err
	}
	type routeKey struct {
		protocol string
		port     uint16
	}
	routes := map[routeKey]model.RouteSpec{}
	for _, route := range applied.Routes {
		if !route.EdgeAccounted {
			continue
		}
		for _, protocol := range []string{"tcp", "udp"} {
			if route.Protocol == protocol || route.Protocol == "both" {
				routes[routeKey{protocol, route.PublicPort}] = route
			}
		}
	}
	now := time.Now().UnixMilli()
	result := make([]accesslog.EdgeSample, 0, len(counters))
	for _, counter := range counters {
		route, ok := routes[routeKey{counter.Protocol, counter.PublicPort}]
		if !ok || counter.Packets == 0 {
			continue
		}
		tag := route.InboundTag
		if tag == "" {
			tag = route.InboundID
		}
		result = append(result, accesslog.EdgeSample{Event: accesslog.Event{
			ObservedAtMS: now, PanelID: route.PanelID, ContainerName: "edge-ingress",
			InboundTag: tag, SourceIP: counter.SourceIP, SourcePort: counter.SourcePort,
			PublicPort: counter.PublicPort, Destination: route.DestinationIP,
			TranslatedSourcePort: counter.TranslatedSourcePort,
			DestinationPort:      route.DestinationPort, Network: counter.Protocol,
			Outcome: counter.Kind,
		}, Cumulative: counter.Packets, PublicPort: counter.PublicPort})
	}
	return result, nil
}

func (s *Service) accessSources(ctx context.Context) ([]accesslog.Source, error) {
	applied, err := s.store.Applied()
	if err != nil || applied.Generation == 0 || applied.Role == "relay" {
		return nil, err
	}
	paths, err := s.docker.LogPaths(ctx, applied.Containers)
	if err != nil {
		return nil, err
	}
	sources := make([]accesslog.Source, 0, len(paths))
	for _, container := range applied.Containers {
		if path := paths[container.Name]; path != "" {
			sources = append(sources, accesslog.Source{
				ContainerName: container.Name, PanelID: container.PanelID, Path: path,
			})
		}
	}
	sources = append(sources, socketCaptureSources(applied.Containers)...)
	if path := os.Getenv("O3_CONNTRACK_RAW_PATH"); path != "" {
		sources = append(sources, accesslog.Source{ContainerName: "__host_conntrack__", Path: path})
	}
	return sources, nil
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /v1/status", s.auth(s.status))
	mux.HandleFunc("GET /v1/observability", s.auth(s.observability))
	mux.HandleFunc("GET /v1/metering", s.auth(s.metering))
	mux.HandleFunc("GET /v1/metering/metadata", s.auth(s.meteringMetadata))
	mux.HandleFunc("GET /v1/snapshot", s.auth(s.snapshot))
	mux.HandleFunc("POST /v1/probes", s.auth(s.probes))
	mux.HandleFunc("POST /v1/update", s.auth(s.update))
	mux.HandleFunc("POST /v1/plan", s.authMutation(s.plan))
	mux.HandleFunc("PUT /v1/state", s.authMutation(s.apply))
	mux.HandleFunc("GET /v1/shared-node/stats", s.auth(s.sharedNodeProxy))
	mux.HandleFunc("GET /v1/shared-node/panels/{panel}/usage", s.auth(s.sharedNodeProxy))
	mux.HandleFunc("PUT /v1/shared-node/panels/{panel}/users", s.authMutation(s.sharedNodeProxy))
	return s.allowController(http.MaxBytesHandler(mux, 16<<20))
}

// sharedNodeProxy exposes only the panel-scoped snapshot/usage and aggregate
// stats endpoints through the already authenticated O3 agent connection. The
// shared container's management listener remains unpublished outside Docker.
func (s *Service) sharedNodeProxy(w http.ResponseWriter, r *http.Request) {
	applied, err := s.store.Applied()
	if err != nil || applied.SharedNode == nil {
		writeError(w, http.StatusNotFound, "shared node is not enabled")
		return
	}
	var sharedContainer *model.ContainerSpec
	for i := range applied.Containers {
		if applied.Containers[i].Name == applied.SharedNode.Container {
			sharedContainer = &applied.Containers[i]
			break
		}
	}
	if sharedContainer == nil {
		writeError(w, http.StatusServiceUnavailable, "shared node container is missing")
		return
	}
	sharedAuth := strings.TrimSpace(r.Header.Get("X-O3-Shared-Authorization"))
	if !strings.HasPrefix(sharedAuth, "Bearer ") || len(strings.TrimSpace(strings.TrimPrefix(sharedAuth, "Bearer "))) < 32 {
		writeError(w, http.StatusUnauthorized, "shared node authorization is required")
		return
	}
	var localPath string
	if r.URL.Path == "/v1/shared-node/stats" && r.Method == http.MethodGet {
		localPath = "/v1/node/stats"
	} else {
		panelID := r.PathValue("panel")
		allowed := false
		for _, panel := range applied.SharedNode.Panels {
			if panel.PanelID == panelID {
				allowed = true
				break
			}
		}
		if !allowed {
			writeError(w, http.StatusNotFound, "panel is outside this node's shared scope")
			return
		}
		switch r.Method {
		case http.MethodGet:
			localPath = "/v1/panels/" + url.PathEscape(panelID) + "/usage"
		case http.MethodPut:
			localPath = "/v1/panels/" + url.PathEscape(panelID) + "/users"
		default:
			writeError(w, http.StatusMethodNotAllowed, "unsupported shared node operation")
			return
		}
	}
	port := applied.SharedNode.ManagementContainerPort
	if port == 0 {
		writeError(w, http.StatusServiceUnavailable, "shared node management port is invalid")
		return
	}
	target := "http://" + net.JoinHostPort(sharedContainer.IPv4, strconv.Itoa(int(port))) + localPath
	var body io.Reader
	if r.Method == http.MethodPut && r.Body != nil {
		payload, err := io.ReadAll(io.LimitReader(r.Body, (16<<20)+1))
		if err != nil || len(payload) > 16<<20 {
			writeError(w, http.StatusRequestEntityTooLarge, "shared node request exceeded the size limit")
			return
		}
		// The shared-node HTTP handler requires Content-Length. Buffering this
		// bounded snapshot also prevents net/http from switching the internal
		// request to chunked transfer encoding.
		body = bytes.NewReader(payload)
	}
	request, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		writeError(w, http.StatusBadGateway, "shared node request could not be created")
		return
	}
	request.Header.Set("Authorization", sharedAuth)
	request.Header.Set("Accept", "application/json")
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second, KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   90 * time.Second,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		writeError(w, http.StatusBadGateway, "shared node is unavailable")
		return
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, (16<<20)+1))
	if err != nil || len(payload) > 16<<20 {
		writeError(w, http.StatusBadGateway, "shared node response exceeded the size limit")
		return
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(response.StatusCode)
	_, _ = w.Write(payload)
}

func (s *Service) authMutation(next http.HandlerFunc) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		if !s.dataPlaneAllowed() {
			writeError(w, http.StatusLocked, "agent boot incarnation is quarantined")
			return
		}
		next(w, r)
	})
}

type updateRequest struct {
	Release        string `json:"release"`
	LauncherSHA256 string `json:"launcher_sha256"`
}

func validHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (s *Service) upgradeURL(release string) (string, error) {
	parsed, err := url.Parse(s.cfg.ControllerURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", errors.New("controller URL is unavailable")
	}
	marker := "/agent/heartbeat/" + url.PathEscape(s.cfg.NodeID)
	if !strings.HasSuffix(parsed.Path, marker) {
		return "", errors.New("controller heartbeat URL has an unsupported path")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, marker) + "/agent/upgrade/" + url.PathEscape(s.cfg.NodeID)
	parsed.RawQuery = url.Values{"release": []string{release}}.Encode()
	parsed.Fragment = ""
	return parsed.String(), nil
}

func (s *Service) scheduleUpdate(ctx context.Context, wanted updateRequest) (
	status string, resultErr error,
) {
	if !validHexDigest(wanted.Release) || !validHexDigest(wanted.LauncherSHA256) {
		return "", errors.New("invalid agent release manifest")
	}
	if s.cfg.Version == wanted.Release {
		return "current", nil
	}
	s.updateMu.Lock()
	if s.updateState.Pending {
		s.updateMu.Unlock()
		return "pending", nil
	}
	s.updateState = UpdateState{
		Pending:       true,
		TargetRelease: wanted.Release,
		RequestedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := s.store.SaveUpdate(s.updateState); err != nil {
		s.updateMu.Unlock()
		return "", fmt.Errorf("persist update state: %w", err)
	}
	s.updateMu.Unlock()
	failed := true
	defer func() {
		if failed {
			if resultErr == nil {
				resultErr = errors.New("update scheduling failed")
			}
			s.finishUpdate(resultErr)
		}
	}()

	upgradeURL, err := s.upgradeURL(wanted.Release)
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, upgradeURL, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	s.addIncarnationHeaders(request)
	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("download upgrade launcher: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download upgrade launcher: HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 512<<10))
	if err != nil {
		return "", fmt.Errorf("read upgrade launcher: %w", err)
	}
	actual := fmt.Sprintf("%x", sha256.Sum256(body))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(wanted.LauncherSHA256)) != 1 {
		return "", errors.New("upgrade launcher checksum mismatch")
	}
	directory := filepath.Join(s.cfg.StateDir, "updates")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(directory, wanted.Release+".sh")
	temporary := path + ".new"
	if err := os.WriteFile(temporary, body, 0700); err != nil {
		return "", err
	}
	if err := os.Rename(temporary, path); err != nil {
		return "", err
	}
	unit := "o3-agent-update-" + wanted.Release[:16]
	command := exec.Command(
		"systemd-run", "--quiet", "--collect", "--wait", "--unit="+unit,
		"/bin/sh", path,
	)
	go func() {
		output, runErr := command.CombinedOutput()
		if runErr != nil {
			detail := fmt.Errorf("%w: %s", runErr, strings.TrimSpace(string(output)))
			slog.Error("automatic agent update failed", "release", wanted.Release,
				"err", runErr, "output", strings.TrimSpace(string(output)))
			s.finishUpdate(detail)
		}
	}()
	failed = false
	return "scheduled", nil
}

func (s *Service) finishUpdate(updateErr error) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	s.updateState.Pending = false
	s.updateState.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if updateErr != nil {
		s.updateState.Error = updateErr.Error()
	} else {
		s.updateState.Error = ""
	}
	if err := s.store.SaveUpdate(s.updateState); err != nil {
		slog.Error("persist agent update result", "err", err)
	}
}

func (s *Service) updateSnapshot() UpdateState {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	return s.updateState
}

func (s *Service) update(w http.ResponseWriter, r *http.Request) {
	var wanted updateRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wanted); err != nil {
		writeError(w, http.StatusBadRequest, "invalid update request")
		return
	}
	status, err := s.scheduleUpdate(r.Context(), wanted)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	code := http.StatusAccepted
	if status == "current" {
		code = http.StatusOK
	}
	writeJSON(w, code, map[string]any{"status": status, "release": wanted.Release})
}

func (s *Service) observability(w http.ResponseWriter, r *http.Request) {
	response, _, err := s.cachedObservability(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Service) cachedObservability(ctx context.Context) (observabilityResponse, time.Duration, error) {
	applied, err := s.store.Applied()
	if err != nil {
		return observabilityResponse{}, 0, err
	}
	s.observationMu.Lock()
	defer s.observationMu.Unlock()
	if !s.observationAt.IsZero() && s.observation.Identity.Generation == applied.Generation && time.Since(s.observationAt) < 25*time.Second {
		return s.observation, time.Since(s.observationAt), nil
	}
	observeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	containers := []dockerruntime.ContainerObservation{}
	if len(applied.Containers) > 0 {
		containers = s.docker.Observe(observeCtx, applied.Containers)
	}

	containerByIP := make(map[string]string, len(applied.Containers))
	for _, container := range applied.Containers {
		containerByIP[container.IPv4] = container.Name
	}
	routes := make([]observabilityRoute, 0, len(applied.Routes))
	for _, route := range applied.Routes {
		routes = append(routes, observabilityRoute{
			PublicPort: route.PublicPort, Protocol: route.Protocol,
			DestinationIP: route.DestinationIP, DestinationPort: route.DestinationPort,
			DestinationContainer: containerByIP[route.DestinationIP], Mode: route.Mode,
			PanelID: route.PanelID, InboundID: route.InboundID,
		})
	}

	counts := observabilityCounts{DesiredContainers: len(applied.Containers), Routes: len(routes)}
	for _, container := range containers {
		if container.Missing {
			counts.MissingContainers++
			continue
		}
		if container.Running {
			counts.RunningContainers++
		}
		if container.Running && (container.Health == "healthy" || container.Health == "none") {
			counts.HealthyContainers++
		} else {
			counts.UnhealthyContainers++
		}
	}

	response := observabilityResponse{
		Identity: observabilityIdentity{
			Version: applied.Version, Generation: applied.Generation, NodeID: applied.NodeID,
			Role: applied.Role, Hash: applied.Hash, AppliedAt: applied.AppliedAt,
		},
		Host: s.host.Snapshot(), Counts: counts, Containers: containers, Routes: routes,
		NetworkOptimizer: s.optimizer.Snapshot(),
	}
	s.observation = response
	s.observationAt = time.Now()
	s.observationError = ""
	return response, 0, nil
}

func (s *Service) allowController(next http.Handler) http.Handler {
	if len(s.cfg.AllowedCIDRs) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			writeError(w, http.StatusForbidden, "source address is not allowed")
			return
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			writeError(w, http.StatusForbidden, "source address is not allowed")
			return
		}
		// Local health and upgrade verification must remain available even when
		// the management API is restricted to controller CIDRs.
		if addr.IsLoopback() {
			next.ServeHTTP(w, r)
			return
		}
		for _, prefix := range s.cfg.AllowedCIDRs {
			if prefix.Contains(addr) {
				next.ServeHTTP(w, r)
				return
			}
		}
		writeError(w, http.StatusForbidden, "source address is not allowed")
	})
}

func (s *Service) Run(ctx context.Context) error {
	s.runCtx, s.runCancel = context.WithCancel(context.Background())
	defer s.runCancel()
	s.backgroundWG.Add(1)
	go func() {
		defer s.backgroundWG.Done()
		s.host.Run(ctx)
	}()
	accessCtx, stopAccess := context.WithCancel(context.Background())
	telemetryCtx, stopTelemetry := context.WithCancel(context.Background())
	defer func() {
		stopTelemetry()
		if !s.telemetry.Wait(8 * time.Second) {
			slog.Error("telemetry spool drain deadline reached; sealed snapshots remain durable")
		}
		stopAccess()
		if !s.access.Wait(10 * time.Second) {
			slog.Error("access-log collector drain deadline reached; unsealed events will be replayed from source logs on restart")
		}
	}()
	if s.cfg.ControllerURL != "" {
		s.backgroundWG.Add(1)
		go func() {
			defer s.backgroundWG.Done()
			s.heartbeat(ctx)
		}()
	}
	server := &http.Server{Addr: s.cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		slog.Info("o3-agent listening", "address", s.cfg.Listen, "node", s.cfg.NodeID, "role", s.cfg.Role)
		errCh <- server.ListenAndServe()
	}()
	// Management is available first. This changes individual /proc/sys keys;
	// it never reloads sysctl globally or alters nftables/conntrack.
	if err := s.optimizer.Reconcile(s.runCtx, "startup"); err != nil {
		slog.Error("dynamic network profile startup reconciliation failed", "err", err)
	}
	s.backgroundWG.Add(1)
	go func() {
		defer s.backgroundWG.Done()
		s.optimizer.Run(s.runCtx)
	}()
	go s.access.Run(accessCtx)
	go s.telemetry.Run(telemetryCtx)
	s.startDataPlaneWhenReady()
	select {
	case <-ctx.Done():
		s.statusMu.Lock()
		s.shuttingDown = true
		s.statusMu.Unlock()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		shutdownErr := server.Shutdown(shutdownCtx)
		cancel()
		drained := make(chan struct{})
		go func() { s.jobWG.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-time.After(s.cfg.DrainTimeout):
			slog.Warn("reconciliation drain deadline reached; cancelling active jobs")
		}
		s.runCancel()
		backgroundDrained := make(chan struct{})
		go func() { s.backgroundWG.Wait(); close(backgroundDrained) }()
		select {
		case <-backgroundDrained:
		case <-time.After(5 * time.Second):
			slog.Warn("background worker drain deadline reached")
		}
		return shutdownErr
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (s *Service) startDataPlaneWhenReady() {
	if !s.cfg.ApplyEnabled {
		return
	}
	s.backgroundWG.Add(1)
	go func() {
		defer s.backgroundWG.Done()
		select {
		case <-s.runCtx.Done():
			return
		case <-s.optimizer.Ready():
		}
		if !s.dataPlaneAllowed() {
			slog.Error("data-plane activation blocked by incarnation fence", "incarnation", s.incarnationSnapshot())
			return
		}
		s.dataPlaneMu.Lock()
		if s.dataPlaneStarted {
			s.dataPlaneMu.Unlock()
			return
		}
		s.dataPlaneStarted = true
		s.dataPlaneMu.Unlock()
		s.backgroundWG.Add(2)
		go func() { defer s.backgroundWG.Done(); s.restoreLoop(s.runCtx) }()
		go func() { defer s.backgroundWG.Done(); s.repairLoop(s.runCtx) }()
	}()
}

func (s *Service) resumeDataPlane() {
	s.startDataPlaneWhenReady()
	s.dataPlaneMu.Lock()
	started := s.dataPlaneStarted
	s.dataPlaneMu.Unlock()
	if started && s.dataPlaneAllowed() {
		s.backgroundWG.Add(1)
		go func() { defer s.backgroundWG.Done(); s.restoreLoop(s.runCtx) }()
	}
}

func (s *Service) restoreLoop(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		if !s.dataPlaneAllowed() {
			return
		}
		if !s.mu.TryLock() {
			if !waitContext(ctx, backoff) {
				return
			}
			continue
		}
		err := s.restore(ctx)
		s.mu.Unlock()
		if err == nil {
			s.setError(nil)
			s.recoverPending(ctx)
			return
		}
		s.setError(err)
		slog.Error("restore applied state failed; retrying", "err", err, "backoff", backoff)
		if !waitContext(ctx, backoff) {
			return
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (s *Service) recoverPending(ctx context.Context) {
	if !s.dataPlaneAllowed() {
		return
	}
	desired, desiredErr := s.store.Desired()
	applied, appliedErr := s.store.Applied()
	if desiredErr != nil || appliedErr != nil || desired.Generation <= applied.Generation {
		return
	}
	if !s.mu.TryLock() {
		return
	}
	plan, err := s.buildPlan(ctx, desired)
	if err != nil {
		s.mu.Unlock()
		s.setError(fmt.Errorf("recover pending generation: %w", err))
		return
	}
	if plan.Noop {
		s.mu.Unlock()
		return
	}
	s.setJob(true, desired.Generation)
	s.jobWG.Add(1)
	go s.reconcile(desired, plan)
}

func waitContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func failedDataPlaneContainers(
	check dataPlaneCheck, containers []model.ContainerSpec,
) []model.ContainerSpec {
	failed := make(map[string]bool, len(check.FailedBackends))
	for _, address := range check.FailedBackends {
		failed[address] = true
	}
	result := make([]model.ContainerSpec, 0, len(failed))
	for _, container := range containers {
		if failed[container.IPv4] {
			result = append(result, container)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// repairLocalDataPlane closes the gap between a healthy container supervisor
// and a dead child proxy. Two consecutive checks are required to avoid acting
// on a short reload window, and each container has a five-minute restart
// cooldown so a persistent panel/configuration error cannot create a loop.
func (s *Service) repairLocalDataPlane(
	ctx context.Context, applied model.AppliedState,
) (resultErr error) {
	defer func() {
		if err := s.store.SaveDataPlaneRepairs(s.dataPlaneRepairs); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("persist data-plane repair state: %w", err)
		}
	}()
	check := verifyLocalDataPlane(ctx, applied.Routes, applied.Role == "relay")
	failed := failedDataPlaneContainers(check, applied.Containers)
	failedNames := make(map[string]bool, len(failed))
	for _, container := range failed {
		failedNames[container.Name] = true
	}
	for name := range s.dataPlaneRepairs {
		if !failedNames[name] {
			state := s.dataPlaneRepairs[name]
			state.ConsecutiveFailures = 0
			// Retain the last successful restart long enough to enforce the
			// cooldown across a fresh incident. The generation marks one
			// in-flight incident, not a lifetime ban on repairing unchanged
			// desired state.
			if state.Phase == "recovered" {
				state.AttemptedGeneration = 0
			}
			if !state.LastRestart.IsZero() && time.Since(state.LastRestart) >= time.Hour {
				delete(s.dataPlaneRepairs, name)
			} else {
				s.dataPlaneRepairs[name] = state
			}
		}
	}
	if check.Healthy || len(failed) == 0 {
		return nil
	}

	now := time.Now()
	for _, container := range failed {
		state := s.dataPlaneRepairs[container.Name]
		state.ConsecutiveFailures++
		s.dataPlaneRepairs[container.Name] = state
		if state.ConsecutiveFailures == 1 {
			s.recordRepairEvent("detected", applied.Generation, container.Name, container.PanelID, "")
			slog.Warn(
				"customer data-plane listener check failed; awaiting confirmation",
				"container", container.Name, "panel", container.PanelID,
				"backend", container.IPv4,
			)
		}
		if state.ConsecutiveFailures < 2 || state.AttemptedGeneration == applied.Generation ||
			(!state.LastRestart.IsZero() && now.Sub(state.LastRestart) < 5*time.Minute) {
			continue
		}

		state.ConsecutiveFailures = 0
		s.recordRepairEvent("confirmed", applied.Generation, container.Name, container.PanelID, "")
		state.LastRestart = now
		state.AttemptedGeneration = applied.Generation
		state.Phase = "repairing"
		state.Error = ""
		s.dataPlaneRepairs[container.Name] = state
		s.recordRepairEvent("repairing", applied.Generation, container.Name, container.PanelID, "")
		slog.Warn(
			"restarting container after confirmed customer data-plane failure",
			"container", container.Name, "panel", container.PanelID,
			"backend", container.IPv4,
		)
		repairCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		current, currentErr := s.store.Applied()
		if currentErr != nil || current.Generation != applied.Generation {
			cancel()
			return fmt.Errorf("repair generation changed before mutation")
		}
		_, err := s.docker.RestartContainer(repairCtx, container)
		if err != nil {
			cancel()
			state.Phase, state.Error = "failed", err.Error()
			s.dataPlaneRepairs[container.Name] = state
			s.recordRepairEvent("failed", applied.Generation, container.Name, container.PanelID, err.Error())
			slog.Error(
				"customer data-plane container repair failed",
				"container", container.Name, "panel", container.PanelID, "err", err,
			)
			return fmt.Errorf("repair data-plane container %s: %w", container.Name, err)
		}
		containerRoutes := make([]model.RouteSpec, 0)
		for _, route := range applied.Routes {
			if route.Mode == "local" && route.DestinationIP == container.IPv4 {
				containerRoutes = append(containerRoutes, route)
			}
		}
		for sample := 0; sample < 2; sample++ {
			verified := verifyLocalDataPlane(repairCtx, containerRoutes)
			if !verified.Healthy || !verified.Complete {
				cancel()
				state.Phase = "failed"
				state.Error = fmt.Sprintf("original listener failure remains after repair: %v", verified.Failures)
				s.dataPlaneRepairs[container.Name] = state
				s.recordRepairEvent("failed", applied.Generation, container.Name, container.PanelID, state.Error)
				return fmt.Errorf("repair data-plane container %s: %s", container.Name, state.Error)
			}
			if sample == 0 && !waitContext(repairCtx, 2*time.Second) {
				cancel()
				return repairCtx.Err()
			}
		}
		cancel()
		state.Phase = "recovered"
		s.dataPlaneRepairs[container.Name] = state
		s.recordRepairEvent("recovered", applied.Generation, container.Name, container.PanelID, "")
		slog.Info("customer data-plane repair verified", "container", container.Name,
			"panel", container.PanelID, "generation", applied.Generation)
		// One bounded repair per cycle prevents a correlated panel failure from
		// restarting every customer container at once.
		return nil
	}
	return nil
}

func (s *Service) repairLoop(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.RepairInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !s.dataPlaneAllowed() {
			continue
		}
		if !s.mu.TryLock() {
			continue
		}
		applied, err := s.store.Applied()
		if err != nil || applied.Generation == 0 {
			s.mu.Unlock()
			continue
		}
		plan, err := s.buildPlan(ctx, applied.DesiredState)
		if err != nil {
			s.mu.Unlock()
			continue
		}
		if plan.Noop {
			s.mu.Unlock()
			repairErr := s.repairLocalDataPlane(ctx, applied)
			if repairErr != nil {
				s.setError(repairErr)
			}
			continue
		}
		s.setJob(true, applied.Generation)
		s.jobWG.Add(1)
		go s.reconcile(applied.DesiredState, plan)
	}
}

func managementPort(listen string) int {
	_, rawPort, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func (s *Service) heartbeat(ctx context.Context) {
	client := &http.Client{Timeout: 15 * time.Second}
	report := func() {
		apiPort := managementPort(s.cfg.Listen)
		if apiPort == 0 {
			s.statusMu.Lock()
			s.heartbeatError = "invalid configured management listen address"
			s.statusMu.Unlock()
			return
		}
		update := s.updateSnapshot()
		encoded, _ := json.Marshal(map[string]any{
			"node_id": s.cfg.NodeID, "role": s.currentRole(), "version": s.cfg.Version,
			"instance_id": s.identity.InstanceID, "machine_id_hash": s.identity.MachineIDHash,
			"boot_id": s.identity.BootID, "kernel_boot_id": s.identity.KernelBootID,
			"lease_generation": s.incarnationSnapshot().LeaseGeneration,
			"management_port":  apiPort,
			"update_pending":   update.Pending,
			"update_error":     update.Error,
			"update_release":   update.TargetRelease,
		})
		body := bytes.NewReader(encoded)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.ControllerURL, body)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
		req.Header.Set("Content-Type", "application/json")
		s.addIncarnationHeaders(req)
		resp, err := client.Do(req)
		if err != nil {
			s.statusMu.Lock()
			s.heartbeatError = err.Error()
			s.statusMu.Unlock()
			return
		}
		responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			var failure struct {
				Code            string `json:"code"`
				Mode            string `json:"mode"`
				ActiveBootID    string `json:"active_boot_id"`
				LeaseGeneration uint64 `json:"lease_generation"`
			}
			_ = json.Unmarshal(responseBody, &failure)
			if failure.Mode == "enforce" && strings.HasPrefix(failure.Code, "incarnation_") {
				decision := incarnationDecision{Mode: failure.Mode, Code: failure.Code,
					ActiveBootID:    failure.ActiveBootID,
					LeaseGeneration: failure.LeaseGeneration, Conflict: true}
				s.updateIncarnation(decision)
				go s.fenceDataPlane(context.Background())
			}
			s.statusMu.Lock()
			s.heartbeatError = fmt.Sprintf("controller heartbeat returned HTTP %d", resp.StatusCode)
			s.statusMu.Unlock()
			return
		}
		s.statusMu.Lock()
		s.heartbeatError = ""
		s.lastHeartbeatAt = time.Now().UTC()
		s.statusMu.Unlock()
		var response struct {
			AccessLogs   accesslog.Config      `json:"access_logs"`
			Telemetry    telemetryspool.Config `json:"telemetry"`
			AgentRelease *updateRequest        `json:"agent_release"`
			Incarnation  incarnationDecision   `json:"incarnation"`
		}
		if json.Unmarshal(responseBody, &response) == nil {
			becameActive := false
			if response.Incarnation.Mode != "" || response.Incarnation.Code != "" {
				becameActive = s.updateIncarnation(response.Incarnation)
			}
			s.access.UpdateConfig(response.AccessLogs)
			s.telemetry.UpdateConfig(response.Telemetry)
			if becameActive && s.cfg.ApplyEnabled {
				s.resumeDataPlane()
			}
			if response.AgentRelease != nil && response.AgentRelease.Release != s.cfg.Version {
				wanted := *response.AgentRelease
				go func() {
					if _, updateErr := s.scheduleUpdate(context.Background(), wanted); updateErr != nil {
						slog.Error("heartbeat-triggered agent update failed", "release", wanted.Release, "err", updateErr)
					}
				}()
			}
		}
	}
	report()
	for {
		jitter := time.Duration(25+time.Now().UnixNano()%11) * time.Second
		timer := time.NewTimer(jitter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			report()
		}
	}
}

func (s *Service) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if len(got) != len(s.cfg.Token) || subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Token)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next(w, r)
	}
}

func (s *Service) health(w http.ResponseWriter, _ *http.Request) {
	optimizer := s.optimizer.Snapshot()
	status := "ok"
	if optimizer.State == "error" || optimizer.State == "pending" {
		status = "degraded"
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "node_id": s.cfg.NodeID, "role": s.currentRole(), "instance_id": s.identity.InstanceID, "machine_id_hash": s.identity.MachineIDHash, "boot_id": s.identity.BootID, "kernel_boot_id": s.identity.KernelBootID, "incarnation": s.incarnationSnapshot(), "network_optimizer": optimizer})
}

func (s *Service) currentRole() string {
	applied, err := s.store.Applied()
	if err == nil && applied.Generation > 0 && (applied.Role == "physical" || applied.Role == "relay") {
		return applied.Role
	}
	return s.cfg.Role
}

func (s *Service) status(w http.ResponseWriter, r *http.Request) {
	applied, err := s.store.Applied()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	nftAvailable := exec.Command("nft", "--version").Run() == nil
	checkCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	role := s.currentRole()
	dockerAvailable := role == "relay" || s.docker.Check(checkCtx) == nil
	s.statusMu.RLock()
	lastError := s.lastError
	meterError := s.meterError
	heartbeatError := s.heartbeatError
	lastHeartbeatAt := s.lastHeartbeatAt
	reconciling := s.reconciling
	pendingGeneration := s.pendingGeneration
	s.statusMu.RUnlock()
	s.statusMu.RLock()
	shuttingDown := s.shuttingDown
	s.statusMu.RUnlock()
	optimizer := s.optimizer.Snapshot()
	sharedNode := map[string]any{"enabled": false}
	if spec := applied.SharedNode; spec != nil {
		sharedNode = map[string]any{
			"enabled": true, "container": spec.Container,
			"billing_mode": spec.BillingMode, "inbounds": len(spec.Inbounds),
			"panels": len(spec.Panels),
		}
	}
	response := map[string]any{"node_id": s.cfg.NodeID, "role": role, "version": s.cfg.Version, "instance_id": s.identity.InstanceID, "machine_id_hash": s.identity.MachineIDHash, "boot_id": s.identity.BootID, "kernel_boot_id": s.identity.KernelBootID, "incarnation": s.incarnationSnapshot(), "management_port": managementPort(s.cfg.Listen), "apply_enabled": s.cfg.ApplyEnabled, "uptime_seconds": int(time.Since(s.started).Seconds()), "generation": applied.Generation, "plan_id": applied.PlanID, "pending_generation": pendingGeneration, "reconciling": reconciling, "shutting_down": shuttingDown, "state_hash": applied.Hash, "applied_at": applied.AppliedAt, "routes": len(applied.Routes), "containers": len(applied.Containers), "container_stagger_ms": s.cfg.ContainerStagger.Milliseconds(), "nftables": nftAvailable, "metering": s.nft.MeterTableExists(), "edge_accounting": s.nft.EdgeTableExists(), "meter_error": meterError, "heartbeat_error": heartbeatError, "last_heartbeat_at": lastHeartbeatAt, "docker": dockerAvailable, "last_error": lastError, "access_logs": s.access.Snapshot(), "network_optimizer": optimizer, "network_optimizer_state": optimizer.State, "network_optimizer_critical_ready": optimizer.CriticalReady, "network_profile_revision": optimizer.ProfileRevision, "shared_node": sharedNode, "go": runtime.Version(), "capabilities": []string{"runtime-aware-noop-v1", "route-plan-revision-v1", "data-plane-listener-health-v1", "complete-data-plane-verification-v1", "bounded-data-plane-repair-v2", "autonomous-data-plane-repair-v1", "compact-snapshot-v1", "graceful-reconcile-drain-v1", "autonomous-repair-v1", "receiver-metering-v1", "xray-access-stream-v1", "xray-private-socket-source-v1", "edge-attempt-stream-v1", "edge-tuple-stream-v2", "sampled-nat-map-v1", "deterministic-hop-sample-v1", "bounded-container-logs-v1", "durable-access-spool-v2", "adaptive-access-spool-v1", "agent-port-discovery-v1", "self-update-v1", "dynamic-net-profile-v1", "incarnation-id-v1", "exclusive-incarnation-lease-v1", "shared-node-managed-v1", "shared-node-panel-scope-v1", "shared-node-xray-user-counters-v1"}}
	update := s.updateSnapshot()
	response["update_pending"] = update.Pending
	response["update_error"] = update.Error
	response["update_release"] = update.TargetRelease
	response["update_requested_at"] = update.RequestedAt
	response["update_finished_at"] = update.FinishedAt
	response["configuration_match"] = applied.Generation > 0 && !reconciling && lastError == ""
	response["service_health"] = dockerAvailable
	response["routing_map_health"] = nftAvailable && s.nft.TableExists()
	if r.URL.Query().Get("verify_runtime") == "1" && applied.Generation > 0 {
		plan, verifyErr := s.buildPlan(r.Context(), applied.DesiredState)
		dataPlane := verifyLocalDataPlane(r.Context(), applied.Routes, role == "relay")
		response["runtime_verified"] = verifyErr == nil
		response["runtime_healthy"] = verifyErr == nil && plan.Noop && dataPlane.Healthy
		response["data_plane_health"] = dataPlane.Healthy
		response["data_plane_checked"] = dataPlane.Checked
		response["data_plane_expected"] = dataPlane.Expected
		response["data_plane_completed"] = dataPlane.Completed
		response["data_plane_complete"] = dataPlane.Complete
		response["data_plane_failures"] = dataPlane.Failures
		response["data_plane_failed_panels"] = dataPlane.FailedPanels
		response["data_plane_failed_backends"] = dataPlane.FailedBackends
		response["repair_reasons"] = plan.RepairReasons
		containerHealthy, routingHealthy := verifyErr == nil, verifyErr == nil
		for _, reason := range plan.RepairReasons {
			if strings.HasPrefix(reason, "routing-") {
				routingHealthy = false
			}
			if strings.Contains(reason, "container") {
				containerHealthy = false
			}
		}
		response["service_health"] = dockerAvailable && containerHealthy && dataPlane.Healthy
		response["routing_map_health"] = nftAvailable && routingHealthy
		if verifyErr != nil {
			response["runtime_error"] = verifyErr.Error()
		}
	}
	writeJSON(w, 200, response)
}

func (s *Service) setError(err error) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if err == nil {
		s.lastError = ""
	} else {
		s.lastError = err.Error()
	}
}

func (s *Service) setJob(active bool, generation uint64) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.reconciling = active
	if active {
		s.pendingGeneration = generation
	} else {
		s.pendingGeneration = 0
	}
}

func (s *Service) restore(ctx context.Context) error {
	applied, err := s.store.Applied()
	if err != nil || applied.Generation == 0 {
		return err
	}
	if err := applied.DesiredState.ValidateDynamic(s.cfg.NodeID); err != nil {
		return fmt.Errorf("validate persisted state: %w", err)
	}
	// Restore routing first. Existing containers can continue serving while a
	// temporarily unavailable Docker daemon recovers in the background.
	if err := s.nft.Apply(nft.Render(applied.Routes, s.nft.TableExists())); err != nil {
		return err
	}
	if err := s.ensureMeter(applied.Routes, applied.Role); err != nil {
		s.setMeterError(err)
		slog.Error("meter restore failed", "err", err)
	}
	if err := s.ensureEdge(applied.Routes); err != nil {
		return fmt.Errorf("restore edge accounting: %w", err)
	}
	if applied.Role != "relay" {
		if err := applyMaterials(applied.DesiredState); err != nil {
			return err
		}
		if _, err := s.docker.Apply(ctx, applied.DesiredState); err != nil {
			return err
		}
	}
	return nil
}

type meterCounter struct {
	MeterID                string `json:"meter_id"`
	PanelID                string `json:"panel_id"`
	BackendID              string `json:"backend_id"`
	BackendIP              string `json:"backend_ip"`
	Scope                  string `json:"scope"`
	EdgeAccounted          bool   `json:"edge_accounted"`
	PublicPort             uint16 `json:"public_port"`
	InboundID              string `json:"inbound_id"`
	Protocol               string `json:"protocol"`
	CoreID                 string `json:"core_id"`
	InboundTag             string `json:"inbound_tag"`
	ClientToBackendBytes   uint64 `json:"client_to_backend_bytes"`
	BackendToClientBytes   uint64 `json:"backend_to_client_bytes"`
	ClientToBackendPackets uint64 `json:"client_to_backend_packets"`
	BackendToClientPackets uint64 `json:"backend_to_client_packets"`
}

func (s *Service) metering(w http.ResponseWriter, _ *http.Request) {
	payload, err := s.meteringPayload()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Service) meteringPayload() (map[string]any, error) {
	applied, err := s.store.Applied()
	if err != nil {
		return nil, err
	}
	meterState, err := s.store.Meter()
	if err != nil {
		return nil, err
	}
	kernel, err := s.nft.MeterCounters()
	if err != nil {
		return nil, err
	}
	values := make(map[string]nft.KernelCounter, len(kernel))
	for _, counter := range kernel {
		values[counter.Name] = counter
	}
	groups := nft.MeterGroupsForRole(applied.Routes, applied.Role)
	counters := make([]meterCounter, 0, len(groups))
	for _, group := range groups {
		counter := meterCounter{MeterID: group.MeterID, PanelID: group.PanelID, BackendID: group.BackendID, BackendIP: group.BackendIP, Scope: group.Scope, EdgeAccounted: group.EdgeAccounted, PublicPort: group.PublicPort, InboundID: group.InboundID, Protocol: group.Protocol, CoreID: group.CoreID, InboundTag: group.InboundTag}
		if offset, ok := meterState.Offsets[group.MeterID]; ok {
			counter.ClientToBackendBytes = offset.ClientToBackendBytes
			counter.BackendToClientBytes = offset.BackendToClientBytes
			counter.ClientToBackendPackets = offset.ClientToBackendPackets
			counter.BackendToClientPackets = offset.BackendToClientPackets
		}
		for _, suffix := range []string{"tu", "uu"} {
			value := values["m_"+group.MeterID+"_"+suffix]
			counter.ClientToBackendBytes += value.Bytes
			counter.ClientToBackendPackets += value.Packets
		}
		for _, suffix := range []string{"td", "ud"} {
			value := values["m_"+group.MeterID+"_"+suffix]
			counter.BackendToClientBytes += value.Bytes
			counter.BackendToClientPackets += value.Packets
		}
		counters = append(counters, counter)
	}
	return map[string]any{"node_id": s.cfg.NodeID, "role": applied.Role, "sampled_at": time.Now().UTC(), "counter_epoch": meterState.Epoch, "policy_hash": meterState.PolicyHash, "counters": counters}, nil
}

func (s *Service) meteringMetadata(w http.ResponseWriter, _ *http.Request) {
	applied, err := s.store.Applied()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	meterState, err := s.store.Meter()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": s.cfg.NodeID, "role": applied.Role,
		"policy_hash": meterState.PolicyHash,
		"meters":      nft.MeterGroupsForRole(applied.Routes, applied.Role),
	})
}

func summarizePanels(containers []dockerruntime.ContainerObservation) []panelResourceSummary {
	byPanel := make(map[string]*panelResourceSummary)
	for _, container := range containers {
		panelID := container.PanelID
		if panelID == "" {
			panelID = "unassigned"
		}
		item := byPanel[panelID]
		if item == nil {
			item = &panelResourceSummary{PanelID: panelID}
			byPanel[panelID] = item
		}
		item.Containers++
		if container.Running {
			item.Running++
		}
		if container.Running && (container.Health == "healthy" || container.Health == "none") {
			item.Healthy++
		}
		if container.Missing {
			item.Missing++
		}
		if container.CPUPercent != nil {
			item.CPUPercent += *container.CPUPercent
		}
		if container.MemoryUsageBytes != nil {
			item.MemoryUsageBytes += *container.MemoryUsageBytes
		}
		if container.MemoryLimitBytes != nil {
			item.MemoryLimitBytes += *container.MemoryLimitBytes
		}
	}
	result := make([]panelResourceSummary, 0, len(byPanel))
	for _, item := range byPanel {
		result = append(result, *item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].PanelID < result[j].PanelID })
	return result
}

func containerRestartPolicies(containers []dockerruntime.ContainerObservation) map[string]string {
	policies := make(map[string]string, len(containers))
	for _, container := range containers {
		if container.Name != "" && container.RestartPolicy != "" {
			policies[container.Name] = container.RestartPolicy
		}
	}
	return policies
}

func (s *Service) buildSnapshot(ctx context.Context, compactMeters bool) (map[string]any, error) {
	observation, age, err := s.cachedObservability(ctx)
	if err != nil {
		return nil, err
	}
	metering, meterErr := s.meteringPayload()
	if meterErr != nil {
		s.setMeterError(meterErr)
		metering = map[string]any{"error": meterErr.Error(), "counters": []any{}}
	} else {
		s.setMeterError(nil)
		if compactMeters {
			full, _ := metering["counters"].([]meterCounter)
			compact := make([][5]any, 0, len(full))
			for _, counter := range full {
				compact = append(compact, [5]any{
					counter.MeterID, counter.ClientToBackendBytes, counter.BackendToClientBytes,
					counter.ClientToBackendPackets, counter.BackendToClientPackets,
				})
			}
			metering["counters"] = compact
		}
	}
	applied, appliedErr := s.store.Applied()
	if appliedErr != nil {
		return nil, appliedErr
	}
	dataPlane := verifyLocalDataPlane(ctx, applied.Routes, applied.Role == "relay")
	s.statusMu.RLock()
	control := map[string]any{
		"node_id": s.cfg.NodeID, "role": observation.Identity.Role,
		"version": s.cfg.Version, "generation": observation.Identity.Generation,
		"boot_id": s.identity.BootID, "kernel_boot_id": s.identity.KernelBootID,
		"incarnation":                s.incarnationSnapshot(),
		"capabilities":               []string{"xray-private-socket-source-v1", "incarnation-id-v1", "exclusive-incarnation-lease-v1", "dynamic-net-profile-v1", "complete-data-plane-verification-v1", "bounded-data-plane-repair-v2"},
		"container_restart_policies": containerRestartPolicies(observation.Containers),
		"plan_id":                    applied.PlanID,
		"state_hash":                 observation.Identity.Hash, "reconciling": s.reconciling,
		"pending_generation": s.pendingGeneration, "last_error": s.lastError,
		"configuration_match": !s.reconciling && s.lastError == "",
		"service_health": observation.Counts.MissingContainers == 0 &&
			observation.Counts.UnhealthyContainers == 0 &&
			observation.Counts.RunningContainers == observation.Counts.DesiredContainers &&
			dataPlane.Healthy,
		"routing_map_health":       s.nft.TableExists(),
		"data_plane_health":        dataPlane.Healthy,
		"data_plane_checked":       dataPlane.Checked,
		"data_plane_expected":      dataPlane.Expected,
		"data_plane_completed":     dataPlane.Completed,
		"data_plane_complete":      dataPlane.Complete,
		"data_plane_failures":      dataPlane.Failures,
		"data_plane_failed_panels": dataPlane.FailedPanels,
		"access_logs":              s.access.Snapshot(),
		"telemetry_spool":          s.telemetry.Snapshot(),
		"network_optimizer":        s.optimizer.Snapshot(),
		"data_plane_repair_events": s.repairEventSnapshot(),
	}
	s.statusMu.RUnlock()
	return map[string]any{
		"schema": "compact-snapshot-v1", "sampled_at": time.Now().UTC(),
		"observation_age_ms": age.Milliseconds(), "control": control,
		"observability": map[string]any{
			"identity": observation.Identity, "host": observation.Host,
			"counts": observation.Counts, "panels": summarizePanels(observation.Containers),
		},
		"metering": metering,
	}, nil
}

func (s *Service) snapshot(w http.ResponseWriter, r *http.Request) {
	payload, err := s.buildSnapshot(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Service) setMeterError(err error) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if err == nil {
		s.meterError = ""
	} else {
		s.meterError = err.Error()
	}
}

func (s *Service) ensureMeter(routes []model.RouteSpec, role string) error {
	policyHash := nft.MeterPolicyHashForRole(routes, role)
	state, err := s.store.Meter()
	if err != nil {
		return err
	}
	if state.PolicyHash == policyHash && state.Epoch != "" && s.nft.MeterTableExists() {
		return nil
	}
	// Preserve monotonic values for meters that survive a policy rewrite. This
	// prevents routine desired-state changes from creating an unmetered gap.
	offsets := make(map[string]MeterOffset)
	for id, value := range state.Offsets {
		offsets[id] = value
	}
	if state.Epoch != "" && s.nft.MeterTableExists() {
		if counters, counterErr := s.nft.MeterCounters(); counterErr == nil {
			for _, counter := range counters {
				parts := strings.Split(strings.TrimPrefix(counter.Name, "m_"), "_")
				if len(parts) != 2 {
					continue
				}
				value := offsets[parts[0]]
				switch parts[1] {
				case "tu", "uu":
					value.ClientToBackendBytes += counter.Bytes
					value.ClientToBackendPackets += counter.Packets
				case "td", "ud":
					value.BackendToClientBytes += counter.Bytes
					value.BackendToClientPackets += counter.Packets
				}
				offsets[parts[0]] = value
			}
		}
	}
	wanted := make(map[string]bool)
	for _, group := range nft.MeterGroupsForRole(routes, role) {
		wanted[group.MeterID] = true
	}
	for id := range offsets {
		if !wanted[id] {
			delete(offsets, id)
		}
	}
	if err := s.nft.Apply(nft.RenderMeterForRole(routes, s.nft.MeterTableExists(), role)); err != nil {
		return err
	}
	epoch := state.Epoch
	if epoch == "" {
		epochBytes := make([]byte, 16)
		if _, err := rand.Read(epochBytes); err != nil {
			return fmt.Errorf("create meter epoch: %w", err)
		}
		epoch = hex.EncodeToString(epochBytes)
	}
	return s.store.SaveMeter(MeterState{PolicyHash: policyHash, Epoch: epoch, Offsets: offsets})
}

func (s *Service) ensureEdge(routes []model.RouteSpec) error {
	policyHash := nft.EdgePolicyHash(routes)
	state, err := s.store.Edge()
	if err != nil {
		return err
	}
	exists := s.nft.EdgeTableExists()
	currentSchema := exists && s.nft.EdgeSchemaCurrent()
	if state.PolicyHash == policyHash && currentSchema {
		return nil
	}
	script := nft.RenderEdge(routes, currentSchema)
	if exists && !currentSchema {
		script = nft.RenderEdgeMigration(routes)
	}
	if err := s.nft.Apply(script); err != nil {
		return err
	}
	return s.store.SaveEdge(EdgeState{PolicyHash: policyHash})
}

func decodeState(r *http.Request) (model.DesiredState, error) {
	var state model.DesiredState
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&state); err != nil {
		return state, err
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return state, errors.New("request must contain one JSON object")
	}
	return state, nil
}

func (s *Service) buildPlan(ctx context.Context, state model.DesiredState) (Plan, error) {
	if err := state.ValidateDynamic(s.cfg.NodeID); err != nil {
		return Plan{}, err
	}
	state = state.Sorted()
	hash, err := state.ContentHash()
	if err != nil {
		return Plan{}, err
	}
	applied, err := s.store.Applied()
	if err != nil {
		return Plan{}, err
	}
	appliedHash := applied.Hash
	if applied.Generation > 0 {
		// Recompute so states written by older agents (whose hash included the
		// generation) migrate without requiring a disruptive data-plane apply.
		if value, hashErr := applied.DesiredState.ContentHash(); hashErr == nil {
			appliedHash = value
		}
	}
	hashMatches := applied.Generation > 0 && hash == appliedHash
	plan := Plan{Generation: state.Generation, Hash: hash, Stale: applied.Generation > 0 && state.Generation <= applied.Generation && !hashMatches, RouteCount: len(state.Routes)}
	if plan.Stale {
		return plan, fmt.Errorf("generation %d is not newer than applied generation %d", state.Generation, applied.Generation)
	}
	if state.Role != "relay" {
		plan.Containers, err = s.docker.Plan(ctx, state)
		if err != nil {
			return Plan{}, err
		}
	}
	if hashMatches {
		for _, action := range plan.Containers {
			plan.RepairReasons = append(plan.RepairReasons, action.Kind+":"+action.Target)
		}
		if err := s.nft.RoutingMatches(state.Routes); err != nil {
			plan.RepairReasons = append(plan.RepairReasons, "routing-map-drift:"+err.Error())
			plan.RouteRepair = true
		}
		meter, meterErr := s.store.Meter()
		expectedMeterHash := nft.MeterPolicyHashForRole(state.Routes, state.Role)
		if meterErr != nil || meter.PolicyHash != expectedMeterHash || meter.Epoch == "" || !s.nft.MeterTableExists() {
			plan.RepairReasons = append(plan.RepairReasons, "metering-state-missing-or-stale")
		}
		edge, edgeErr := s.store.Edge()
		if edgeErr != nil || edge.PolicyHash != nft.EdgePolicyHash(state.Routes) || !s.nft.EdgeTableExists() || !s.nft.EdgeSchemaCurrent() {
			plan.RepairReasons = append(plan.RepairReasons, "edge-accounting-state-missing-or-stale")
		}
		plan.RepairReasons = append(plan.RepairReasons, verifyMaterials(state)...)
		s.statusMu.RLock()
		latchedError := s.lastError
		s.statusMu.RUnlock()
		if latchedError != "" {
			plan.RepairReasons = append(plan.RepairReasons, "previous-reconciliation-error")
		}
		plan.Noop = len(plan.RepairReasons) == 0
		plan.Repair = !plan.Noop
	} else {
		plan.RouteRepair = true
	}
	plan.NFTScript = nft.Render(state.Routes, s.nft.TableExists())
	return plan, nil
}

func (s *Service) plan(w http.ResponseWriter, r *http.Request) {
	state, err := decodeState(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	plan, err := s.buildPlan(r.Context(), state)
	if err != nil {
		writeError(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, plan)
}

func (s *Service) apply(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.ApplyEnabled {
		writeError(w, http.StatusForbidden, "apply is disabled on this agent")
		return
	}
	s.statusMu.RLock()
	shuttingDown := s.shuttingDown
	s.statusMu.RUnlock()
	if shuttingDown {
		writeError(w, http.StatusServiceUnavailable, "agent is draining for shutdown")
		return
	}
	if _, err := os.Stat(filepath.Join(s.cfg.StateDir, "upgrade.lock")); err == nil {
		writeError(w, http.StatusConflict, "agent upgrade is in progress")
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, "cannot inspect agent upgrade lock")
		return
	}
	state, err := decodeState(r)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if !s.mu.TryLock() {
		writeError(w, http.StatusConflict, "a reconciliation is already running")
		return
	}
	plan, err := s.buildPlan(r.Context(), state)
	if err != nil {
		s.mu.Unlock()
		writeError(w, 409, err.Error())
		return
	}
	if plan.Noop {
		defer s.mu.Unlock()
		applied, loadErr := s.store.Applied()
		if loadErr != nil {
			writeError(w, 500, loadErr.Error())
			return
		}
		if state.Generation > applied.Generation {
			if err := s.store.SaveDesired(state); err != nil {
				writeError(w, 500, err.Error())
				return
			}
			ack := model.AppliedState{DesiredState: state.Sorted(), Hash: plan.Hash, AppliedAt: applied.AppliedAt}
			if ack.AppliedAt.IsZero() {
				ack.AppliedAt = time.Now().UTC()
			}
			if err := s.store.SaveApplied(ack); err != nil {
				writeError(w, 500, err.Error())
				return
			}
		}
		writeJSON(w, 200, map[string]any{"status": "unchanged", "plan": plan})
		return
	}
	if err := s.store.SaveDesired(state); err != nil {
		s.mu.Unlock()
		writeError(w, 500, err.Error())
		return
	}
	s.setJob(true, state.Generation)
	s.jobWG.Add(1)
	go s.reconcile(state, plan)
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "accepted", "generation": state.Generation, "hash": plan.Hash, "routes": len(state.Routes)})
}

func (s *Service) reconcile(state model.DesiredState, plan Plan) {
	defer s.jobWG.Done()
	defer s.mu.Unlock()
	defer s.setJob(false, 0)
	parent := s.runCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	previous, previousErr := s.store.Applied()
	if state.Role != "relay" {
		if err := applyMaterials(state); err != nil {
			s.setError(err)
			slog.Error("material reconciliation failed", "generation", state.Generation, "err", err)
			return
		}
		if _, err := s.docker.Apply(ctx, state); err != nil {
			s.setError(err)
			slog.Error("container reconciliation failed", "generation", state.Generation, "err", err)
			return
		}
	}
	if plan.RouteRepair {
		if err := s.nft.Apply(plan.NFTScript); err != nil {
			s.setError(err)
			slog.Error("route reconciliation failed", "generation", state.Generation, "err", err)
			return
		}
	}
	// Cut ingress over first, then release backend resources. Stopping keeps
	// durable volumes and credentials intact for a fast future promotion.
	if previousErr == nil && previous.Role == "physical" && state.Role == "relay" {
		names := make([]string, 0, len(previous.Containers))
		for _, container := range previous.Containers {
			names = append(names, container.Name)
		}
		if err := s.docker.StopContainers(ctx, names); err != nil {
			s.setError(err)
			slog.Error("container suspension failed", "generation", state.Generation, "err", err)
			return
		}
	}
	if state.Role != "relay" && len(state.RetireContainers) > 0 {
		if _, err := s.docker.ApplyRetirements(ctx, state.RetireContainers); err != nil {
			s.setError(err)
			slog.Error("container retirement failed", "generation", state.Generation, "err", err)
			return
		}
	}
	if err := s.ensureMeter(state.Routes, state.Role); err != nil {
		s.setMeterError(err)
		slog.Error("meter reconciliation failed", "generation", state.Generation, "err", err)
	} else {
		s.setMeterError(nil)
	}
	if err := s.ensureEdge(state.Routes); err != nil {
		s.setError(err)
		slog.Error("edge accounting reconciliation failed", "generation", state.Generation, "err", err)
		return
	}
	applied := model.AppliedState{DesiredState: state.Sorted(), Hash: plan.Hash, AppliedAt: time.Now().UTC()}
	if err := s.store.SaveApplied(applied); err != nil {
		s.setError(err)
		slog.Error("persist applied state failed", "generation", state.Generation, "err", err)
		return
	}
	s.setError(nil)
	slog.Info("desired state applied", "generation", state.Generation, "routes", len(state.Routes), "containers", len(state.Containers))
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}
