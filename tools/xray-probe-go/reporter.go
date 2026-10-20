package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultProbeRoot = "https://control-api.mehrnet.com/466f203e-97b0-4452-bf3e-8bfeeb8d24c7"
	defaultVantageID = "cellular-primary"
	defaultDelayURL  = "https://www.gstatic.com/generate_204"
)

func defaultConnectivityTargets() []string {
	return []string{
		"https://www.gstatic.com/generate_204",
		"https://cp.cloudflare.com/generate_204",
		"https://www.youtube.com/generate_204",
	}
}

func splitTargets(value string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" && !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	if len(result) == 0 {
		return defaultConnectivityTargets()
	}
	return result
}

var (
	iranCanaries = []string{"khamenei.ir", "217.218.127.127", "2.189.44.44"}
	dnsControls  = []struct{ Name, Address, Scope string }{
		{"Shecan 1", "178.22.122.100", "iran"},
		{"Shecan 2", "185.51.200.2", "iran"},
		{"AsiaTech", "194.225.152.10", "iran"},
		{"Shatel", "85.15.1.14", "iran"},
		{"Cloudflare", "1.1.1.1", "global"},
		{"Google", "8.8.8.8", "global"},
	}
	iranWebsites = []string{
		"https://mci.ir/", "https://milli.gold/",
		"https://app.snapp.taxi/", "https://torob.com/",
	}
)

type monitoredPanel struct {
	PanelID         string `json:"panel_id"`
	Name            string `json:"name"`
	SubscriptionURL string `json:"subscription_url"`
}

type candidateSelector struct {
	PanelID      string `json:"panel_id"`
	HostID       string `json:"host_id"`
	EndpointHost string `json:"endpoint_host"`
	EndpointPort int    `json:"endpoint_port"`
}

type candidateXrayTest struct {
	TestID           string              `json:"test_id"`
	ZoneID           string              `json:"zone_id"`
	CandidateAddress string              `json:"candidate_address"`
	Generation       int                 `json:"generation"`
	Selectors        []candidateSelector `json:"selectors"`
}

type reporterConfig struct {
	GeneratedAtMS       int64               `json:"generated_at_ms"`
	Panels              []monitoredPanel    `json:"panels"`
	Zones               []map[string]any    `json:"zones"`
	CandidateXrayTests  []candidateXrayTest `json:"candidate_xray_tests"`
	XrayTargets         []string            `json:"xray_targets"`
	XrayDelayTestURL    string              `json:"xray_delay_test_url"`
	XrayIntervalSeconds int                 `json:"xray_interval_seconds"`
}

type reporterOptions struct {
	Root        string
	VantageID   string
	ProbeSecret string
	CachePath   string
	StatePath   string
	NoPost      bool
	OutputPath  string
	Workers     int
	ModemURL    string
	ModemKey    string
	SpoolDir    string
	SpoolBytes  int64
}

type probeRelease struct {
	Release            string            `json:"release"`
	Binaries           map[string]string `json:"binaries"`
	SignatureAlgorithm string            `json:"signature_algorithm"`
	Signatures         map[string]string `json:"signatures"`
}

// probeState is deliberately local to the vantage.  It is scheduling advice,
// not routing evidence: a weak mobile link should make the next test gentler
// without causing the controller to conclude anything about an O3 edge.
type probeState struct {
	CompletedAt          float64 `json:"completed_at"`
	BootID               string  `json:"boot_id"`
	CycleSequence        int64   `json:"cycle_sequence"`
	CycleState           string  `json:"cycle_state"`
	CycleStartedWallMS   int64   `json:"cycle_started_wall_ms"`
	CycleStartedUptimeMS int64   `json:"cycle_started_uptime_ms"`
	CompletedWallMS      int64   `json:"completed_wall_ms"`
	CompletedUptimeMS    int64   `json:"completed_uptime_ms"`
	LastFailureRatio     float64 `json:"last_failure_ratio"`
	ConsecutiveStableRun int     `json:"consecutive_stable_runs"`
	LastWorkers          int     `json:"last_workers"`
}

type probeSchedule struct {
	Workers    int           `json:"workers"`
	BatchSize  int           `json:"batch_size"`
	BatchPause time.Duration `json:"-"`
	JitterMin  time.Duration `json:"-"`
	JitterMax  time.Duration `json:"-"`
	Reason     string        `json:"reason"`
}

func (schedule probeSchedule) public() map[string]any {
	return map[string]any{
		"workers":        schedule.Workers,
		"batch_size":     schedule.BatchSize,
		"batch_pause_ms": roundedMS(schedule.BatchPause),
		"jitter_min_ms":  roundedMS(schedule.JitterMin),
		"jitter_max_ms":  roundedMS(schedule.JitterMax),
		"reason":         schedule.Reason,
	}
}

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func directHTTPClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = ipv4DialContext
	return &http.Client{Transport: transport, Timeout: timeout}
}

func controlHTTPClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	transport.DialContext = ipv4DialContext
	return &http.Client{Transport: transport, Timeout: timeout}
}

func ipv4DialContext(ctx context.Context, _ string, address string) (net.Conn, error) {
	// The Iranian customer path is IPv4-only. A successful IPv6 connection is
	// not evidence that a node, hostname, or controller is reachable by users.
	// Constrain every reporter HTTP/TCP socket to IPv4 so AAAA records can never
	// influence health classification or route planning.
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, "tcp4", address)
}

func (options reporterOptions) authorization() string {
	if strings.TrimSpace(options.VantageID) == "" || strings.TrimSpace(options.ProbeSecret) == "" {
		return ""
	}
	return "Bearer " + options.VantageID + ":" + options.ProbeSecret
}

func fetchJSON(client *http.Client, endpoint string, destination any,
	authorization string) (float64, error) {
	started := time.Now()
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("User-Agent", "O3-Probe/1")
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	response, err := client.Do(request)
	latency := roundedMS(time.Since(started))
	if err != nil {
		return latency, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return latency, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	return latency, json.NewDecoder(io.LimitReader(response.Body, 32<<20)).Decode(destination)
}

func atomicWrite(path string, payload []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".o3-probe-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(payload); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if directory, err := os.Open(filepath.Dir(path)); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

func loadReporterConfig(options reporterOptions) (reporterConfig, map[string]any, error) {
	endpoint := options.Root + "/api/v1/probe/config"
	direct := directHTTPClient(15 * time.Second)
	var config reporterConfig
	latency, err := fetchJSON(direct, endpoint, &config, options.authorization())
	controller := map[string]any{"ok": err == nil, "latency_ms": latency, "error": nil}
	if err != nil {
		controller["latency_ms"] = nil
		controller["error"] = truncateError(err, 200)
		config = reporterConfig{}
		_, controlErr := fetchJSON(
			controlHTTPClient(15*time.Second), endpoint, &config, options.authorization(),
		)
		if controlErr != nil {
			payload, readErr := os.ReadFile(options.CachePath)
			if readErr != nil || json.Unmarshal(payload, &config) != nil {
				return reporterConfig{}, controller, fmt.Errorf("load probe config: direct=%v control=%v cache=%v", err, controlErr, readErr)
			}
		}
	}
	if payload, marshalErr := json.Marshal(config); marshalErr == nil {
		_ = atomicWrite(options.CachePath, payload, 0o600)
	}
	// Keep the legacy contract: older controllers may omit `zones` from the
	// probe document and expose them through the dedicated zones endpoint.
	if config.Zones == nil {
		var payload struct {
			Zones []map[string]any `json:"zones"`
		}
		if _, zonesErr := fetchJSON(
			controlHTTPClient(15*time.Second), options.Root+"/api/v1/zones", &payload,
			options.authorization(),
		); zonesErr != nil {
			return reporterConfig{}, controller, fmt.Errorf("load probe zones: %w", zonesErr)
		}
		config.Zones = payload.Zones
	}
	return config, controller, nil
}

func truncateError(err error, length int) string {
	if err == nil {
		return ""
	}
	value := fmt.Sprintf("%T: %v", err, err)
	if len(value) > length {
		return value[:length]
	}
	return value
}

var (
	packetLossPattern = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)%\s+packet loss`)
	rttPattern        = regexp.MustCompile(`(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = [0-9.]+/([0-9.]+)/`)
)

func icmpProbe(host string) (any, any, any, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "ping", "-4", "-n", "-c", "3", "-W", "2", host).CombinedOutput()
	text := string(output)
	match := packetLossPattern.FindStringSubmatch(text)
	if len(match) < 2 {
		if err == nil {
			err = errors.New("ICMP output could not be parsed")
		}
		return nil, nil, nil, truncateError(err, 250)
	}
	loss, _ := strconv.ParseFloat(match[1], 64)
	var average any
	if values := rttPattern.FindStringSubmatch(text); len(values) > 1 {
		average, _ = strconv.ParseFloat(values[1], 64)
	}
	ok := loss < 100
	errorText := ""
	if !ok {
		errorText = "100% ICMP packet loss"
	}
	return ok, loss, average, errorText
}

func dnsControlProbe(name, address, scope string) map[string]any {
	requestIDBytes := make([]byte, 2)
	_, _ = rand.Read(requestIDBytes)
	requestID := binary.BigEndian.Uint16(requestIDBytes)
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[0:2], requestID)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	for _, label := range strings.Split("mci.ir", ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, []byte(label)...)
	}
	packet = append(packet, 0, 0, 1, 0, 1)
	started := time.Now()
	connection, err := net.DialTimeout("udp4", net.JoinHostPort(address, "53"), 3*time.Second)
	if err == nil {
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = connection.Write(packet)
	}
	response := make([]byte, 2048)
	if err == nil {
		var count int
		count, err = connection.Read(response)
		if err == nil && (count < 12 || binary.BigEndian.Uint16(response[:2]) != requestID) {
			err = errors.New("invalid DNS response")
		}
	}
	row := map[string]any{
		"name": name, "address": address, "scope": scope, "ok": err == nil,
		"latency_ms": nil, "error": nil,
	}
	if err == nil {
		row["latency_ms"] = roundedMS(time.Since(started))
	} else {
		row["error"] = truncateError(err, 160)
	}
	return row
}

func webControlProbe(client *http.Client, endpoint, scope string) map[string]any {
	started := time.Now()
	request, _ := http.NewRequest(http.MethodGet, endpoint, nil)
	request.Header.Set("User-Agent", "O3-Probe/1")
	request.Header.Set("Range", "bytes=0-0")
	response, err := client.Do(request)
	row := map[string]any{
		"url": endpoint, "scope": scope, "ok": err == nil,
		"status": nil, "latency_ms": nil, "error": nil,
	}
	if err != nil {
		row["error"] = truncateError(err, 160)
		return row
	}
	defer response.Body.Close()
	_, _ = io.CopyN(io.Discard, response.Body, 1)
	row["status"] = response.StatusCode
	row["latency_ms"] = roundedMS(time.Since(started))
	return row
}

func networkControls(controller map[string]any) map[string]any {
	started := time.Now()
	dnsRows := make([]map[string]any, len(dnsControls))
	webRows := make([]map[string]any, len(iranWebsites))
	canaryRows := make([]map[string]any, len(iranCanaries))
	var group sync.WaitGroup
	for index, control := range dnsControls {
		group.Add(1)
		go func(index int, control struct{ Name, Address, Scope string }) {
			defer group.Done()
			dnsRows[index] = dnsControlProbe(control.Name, control.Address, control.Scope)
		}(index, control)
	}
	direct := directHTTPClient(6 * time.Second)
	for index, endpoint := range iranWebsites {
		group.Add(1)
		go func(index int, endpoint string) {
			defer group.Done()
			webRows[index] = webControlProbe(direct, endpoint, "iran")
		}(index, endpoint)
	}
	for index, target := range iranCanaries {
		group.Add(1)
		go func(index int, target string) {
			defer group.Done()
			ok, loss, latency, errorText := icmpProbe(target)
			canaryRows[index] = map[string]any{
				"target": target, "ok": ok, "packet_loss_pct": loss,
				"latency_ms": latency, "error": nullableString(errorText),
			}
		}(index, target)
	}
	group.Wait()
	return map[string]any{
		"controller": controller, "dns": dnsRows, "websites": webRows,
		"canaries": canaryRows, "duration_ms": roundedMS(time.Since(started)),
	}
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func loadProbeState(path string) probeState {
	payload, err := os.ReadFile(path)
	if err != nil {
		return probeState{}
	}
	var state probeState
	if json.Unmarshal(payload, &state) != nil {
		return probeState{}
	}
	return state
}

func xrayDue(state probeState, interval int) bool {
	bootID := systemBootID()
	uptimeMS := systemUptimeMS()
	if state.BootID == bootID && state.CompletedUptimeMS > 0 && uptimeMS >= state.CompletedUptimeMS {
		return uptimeMS-state.CompletedUptimeMS >= int64(interval)*1000
	}
	return float64(time.Now().UnixNano())/1e9-state.CompletedAt >= float64(interval)
}

func saveProbeState(path string, state probeState) {
	payload, _ := json.Marshal(state)
	_ = atomicWrite(path, payload, 0o600)
}

func markXrayComplete(path string, state *probeState) {
	state.CompletedAt = float64(time.Now().UnixNano()) / 1e9
	state.CycleState = "completed"
	state.CompletedWallMS = time.Now().UnixMilli()
	state.CompletedUptimeMS = systemUptimeMS()
	saveProbeState(path, *state)
}

func systemBootID() string {
	payload, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(payload))
}

func systemUptimeMS() int64 {
	payload, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(payload))
	if len(fields) == 0 {
		return 0
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || seconds < 0 {
		return 0
	}
	return int64(seconds * 1000)

}

func cycleMetadata(state probeState, interval int, cycleState string,
	reportedWallMS, reportedUptimeMS int64, expected, completed int) map[string]any {
	bootID := state.BootID
	if bootID == "" {
		bootID = systemBootID()
	}
	sequence := state.CycleSequence
	nextDueBase := state.CompletedUptimeMS
	if nextDueBase <= 0 {
		nextDueBase = state.CycleStartedUptimeMS
	}
	return map[string]any{
		"probe_contract_version":   3,
		"boot_id":                  bootID,
		"cycle_id":                 fmt.Sprintf("%s:%d", bootID, sequence),
		"cycle_sequence":           sequence,
		"cycle_state":              cycleState,
		"cycle_started_wall_ms":    state.CycleStartedWallMS,
		"cycle_started_uptime_ms":  state.CycleStartedUptimeMS,
		"reported_wall_ms":         reportedWallMS,
		"reported_uptime_ms":       reportedUptimeMS,
		"completed_wall_ms":        state.CompletedWallMS,
		"completed_uptime_ms":      state.CompletedUptimeMS,
		"configs_expected":         expected,
		"configs_completed":        completed,
		"next_cycle_due_uptime_ms": nextDueBase + int64(interval)*1000,
	}
}

func boundedWorkers(value int) int {
	if value < 1 {
		return 1
	}
	if value > 4 {
		return 4
	}
	return value
}

func controlsHealthy(network map[string]any) bool {
	controller, _ := network["controller"].(map[string]any)
	if controller["ok"] != true {
		return false
	}
	if latency, ok := controller["latency_ms"].(float64); ok && latency > 2_000 {
		return false
	}
	canaries, _ := network["canaries"].([]map[string]any)
	canaryOK := false
	for _, row := range canaries {
		if row["ok"] == true {
			canaryOK = true
			break
		}
	}
	if !canaryOK {
		return false
	}
	for _, key := range []string{"dns", "websites"} {
		rows, _ := network[key].([]map[string]any)
		if len(rows) == 0 {
			return false
		}
		passing := 0
		for _, row := range rows {
			if row["ok"] == true {
				passing++
			}
		}
		if passing*2 < len(rows) {
			return false
		}
	}
	return true
}

func scheduleForCycle(maxWorkers int, network map[string]any, _ probeState) probeSchedule {
	maxWorkers = boundedWorkers(maxWorkers)
	workers := maxWorkers
	if workers > 3 {
		workers = 3 // Start conservatively; four remains an explicit ceiling.
	}
	reason := "healthy_controls"
	if !controlsHealthy(network) {
		workers = min(workers, 2)
		reason = "degraded_controls"
	}
	return probeSchedule{
		Workers: workers, BatchSize: 10, BatchPause: time.Second,
		JitterMin: 100 * time.Millisecond, JitterMax: 300 * time.Millisecond,
		Reason: reason,
	}
}

func randomDuration(minimum, maximum time.Duration) time.Duration {
	if maximum <= minimum {
		return minimum
	}
	span := maximum - minimum
	bytes := make([]byte, 8)
	if _, err := rand.Read(bytes); err != nil {
		return minimum + span/2
	}
	value := binary.BigEndian.Uint64(bytes)
	return minimum + time.Duration(value%uint64(span+1))
}

func waitContext(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func failureRatio(rows []map[string]any) float64 {
	attempted := 0
	failed := 0
	for _, row := range rows {
		switch fmt.Sprint(row["status"]) {
		case "ok":
			attempted++
		case "failed":
			attempted++
			failed++
		}
	}
	if attempted == 0 {
		return 0
	}
	return float64(failed) / float64(attempted)
}

func fetchSubscriptions(config reporterConfig) ([]subscriptionRow, []subscriptionRow) {
	executable := []subscriptionRow{}
	controls := []subscriptionRow{}
	type fetched struct {
		panel   monitoredPanel
		payload []byte
		err     error
	}
	channel := make(chan fetched, len(config.Panels))
	semaphore := make(chan struct{}, 8)
	client := directHTTPClient(15 * time.Second)
	for _, panel := range config.Panels {
		go func(panel monitoredPanel) {
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			request, err := http.NewRequest(http.MethodGet, panel.SubscriptionURL, nil)
			if err == nil {
				request.Header.Set("User-Agent", "O3-Probe/1")
				var response *http.Response
				response, err = client.Do(request)
				if err == nil {
					defer response.Body.Close()
					if response.StatusCode < 200 || response.StatusCode >= 300 {
						err = fmt.Errorf("HTTP %d", response.StatusCode)
					} else {
						payload, readErr := io.ReadAll(io.LimitReader(response.Body, 8<<20))
						channel <- fetched{panel: panel, payload: payload, err: readErr}
						return
					}
				}
			}
			channel <- fetched{panel: panel, err: err}
		}(panel)
	}
	for range config.Panels {
		item := <-channel
		host := ""
		if parsed, err := url.Parse(item.panel.SubscriptionURL); err == nil {
			host = parsed.Hostname()
		}
		fetchRow := subscriptionRow{Config: inputConfig{
			PanelID: item.panel.PanelID, ConfigID: "subscription-fetch", Remark: "Subscription endpoint",
			Protocol: "subscription", EndpointHost: host, EndpointPort: 443,
		}}
		if item.err != nil {
			fetchRow.Status = "failed"
			fetchRow.Error = truncateError(item.err, 300)
			controls = append(controls, fetchRow)
			continue
		}
		fetchRow.Status = "ok"
		controls = append(controls, fetchRow)
		for index, uri := range decodeSubscription(item.payload) {
			row, ok := parseShareLink(uri, true)
			if !ok {
				continue
			}
			row.Config.PanelID = item.panel.PanelID
			row.Config.SubscriptionIndex = index
			row.Config.ConfigID = shortHash(fmt.Sprintf("%s\x00%d\x00%s", item.panel.PanelID, index, uri), 20)
			if row.DisplayState == "ignored" {
				controls = append(controls, row)
			} else {
				executable = append(executable, row)
			}
		}
	}
	sort.Slice(executable, func(i, j int) bool {
		if executable[i].Config.PanelID != executable[j].Config.PanelID {
			return executable[i].Config.PanelID < executable[j].Config.PanelID
		}
		return executable[i].Config.SubscriptionIndex < executable[j].Config.SubscriptionIndex
	})
	return executable, controls
}

func rowMap(row subscriptionRow) map[string]any {
	value := map[string]any{
		"panel_id": row.Config.PanelID, "config_id": row.Config.ConfigID,
		"remark": row.Config.Remark, "protocol": row.Config.Protocol,
		"endpoint_host": row.Config.EndpointHost, "endpoint_port": row.Config.EndpointPort,
		"status": row.Status,
	}
	if row.Config.ConnectionID != "" {
		value["connection_id"] = row.Config.ConnectionID
	}
	if row.Config.Transport != "" {
		value["transport"] = row.Config.Transport
	}
	if row.Config.Security != "" {
		value["security"] = row.Config.Security
	}
	if row.Config.Protocol != "subscription" {
		value["subscription_index"] = row.Config.SubscriptionIndex
	}
	if row.Error != "" {
		value["error"] = row.Error
	}
	if row.DisplayState != "" {
		value["display_state"] = row.DisplayState
	}
	if row.IgnoreReason != "" {
		value["ignore_reason"] = row.IgnoreReason
	}
	return value
}

func resultMap(value result, display inputConfig) map[string]any {
	row := map[string]any{
		"panel_id": display.PanelID, "config_id": display.ConfigID,
		"connection_id": display.ConnectionID, "remark": display.Remark,
		"protocol": display.Protocol, "transport": display.Transport,
		"security": display.Security, "endpoint_host": display.EndpointHost,
		"endpoint_port": display.EndpointPort, "subscription_index": display.SubscriptionIndex,
		"status": value.Status,
	}
	if value.ColdTTFBMS != 0 {
		row["cold_ttfb_ms"] = value.ColdTTFBMS
	}
	if value.WarmTTFBMS != 0 {
		row["warm_ttfb_ms"] = value.WarmTTFBMS
	}
	if value.NativeDelayMS != 0 {
		row["native_delay_ms"] = value.NativeDelayMS
	}
	if len(value.NativeSamplesMS) > 0 {
		row["native_samples_ms"] = value.NativeSamplesMS
	}
	if value.WarmMinTTFBMS != 0 {
		row["warm_min_ttfb_ms"] = value.WarmMinTTFBMS
	}
	if len(value.WarmSamplesMS) > 0 {
		row["warm_samples_ms"] = value.WarmSamplesMS
	}
	if value.TargetURL != "" {
		row["target_url"] = value.TargetURL
	}
	if value.Error != "" {
		row["error"] = value.Error
	}
	if value.FailureScope != "" {
		row["failure_scope"] = value.FailureScope
	}
	if value.LatencySemantics != "" {
		row["latency_semantics"] = value.LatencySemantics
	}
	if len(value.TargetAttempts) > 0 {
		row["target_attempts"] = value.TargetAttempts
	}
	return row
}

const (
	reporterProbeRequestTimeout = 6 * time.Second
	reporterProbeHardTimeout    = 30 * time.Second
	reporterProbeMinCycleBudget = 210 * time.Second
	reporterProbeMaxCycleBudget = 30 * time.Minute
)

func probeCycleBudget(jobs int, schedule probeSchedule) time.Duration {
	workers := boundedWorkers(schedule.Workers)
	waves := (max(0, jobs) + workers - 1) / workers
	// Every child has its own hard deadline. The cycle deadline is therefore a
	// workload guard, not a shorter competing timer that silently starves the
	// tail of a subscription list when several paths time out.
	budget := time.Duration(waves)*(reporterProbeHardTimeout+schedule.JitterMax) + 20*time.Second
	if schedule.BatchSize > 0 && jobs > 0 {
		budget += time.Duration((jobs-1)/schedule.BatchSize) * schedule.BatchPause
	}
	if budget < reporterProbeMinCycleBudget {
		return reporterProbeMinCycleBudget
	}
	if budget > reporterProbeMaxCycleBudget {
		return reporterProbeMaxCycleBudget
	}
	return budget
}

func isolatedProbe(ctx context.Context, row inputConfig, targets []string) result {
	answer := result{Status: "unavailable"}
	executable, err := os.Executable()
	if err != nil {
		answer.Error = "resolve probe executable: " + err.Error()
		return answer
	}
	payload, err := json.Marshal(row)
	if err != nil {
		answer.Error = "encode probe input: " + err.Error()
		return answer
	}
	probeContext, cancel := context.WithTimeout(ctx, reporterProbeHardTimeout)
	defer cancel()
	command := exec.CommandContext(
		probeContext, executable, "probe-one", "--targets", strings.Join(targets, ","),
		"--timeout", reporterProbeRequestTimeout.String(),
	)
	command.Stdin = bytes.NewReader(payload)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err = command.Run()
	if probeContext.Err() != nil {
		answer.Error = "probe lifecycle deadline exceeded"
		return answer
	}
	if err != nil {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = err.Error()
		}
		answer.Error = "isolated probe failed: " + truncateError(errors.New(message), 260)
		return answer
	}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil {
		return result{Status: "unavailable", Error: "decode isolated probe result: " + err.Error()}
	}
	return answer
}

func probeSubscriptions(rows []subscriptionRow, targets []string, schedule probeSchedule) []map[string]any {
	// Match the legacy reporter's safety bound. Subscription controls remain
	// visible, while no cycle can execute more than 500 proxy configurations.
	if len(rows) > 500 {
		rows = rows[:500]
	}
	type key struct{ panel, connection string }
	groups := map[key][]inputConfig{}
	canonical := []inputConfig{}
	for _, row := range rows {
		value := row.Config
		groupKey := key{value.PanelID, value.ConnectionID}
		groups[groupKey] = append(groups[groupKey], value)
		if len(groups[groupKey]) > 1 {
			continue
		}
		value.ConfigID = value.ConnectionID
		canonical = append(canonical, value)
	}
	type outcome struct {
		row   inputConfig
		value result
	}
	cycleContext, cancelCycle := context.WithTimeout(
		context.Background(), probeCycleBudget(len(canonical), schedule),
	)
	defer cancelCycle()
	// An unbuffered queue makes the batch pause a real launch pause instead of
	// merely delaying queueing while workers continue to drain a large backlog.
	jobs := make(chan int)
	results := make(chan outcome, len(canonical))
	var group sync.WaitGroup
	workers := boundedWorkers(schedule.Workers)
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for {
				select {
				case <-cycleContext.Done():
					return
				case index, ok := <-jobs:
					if !ok {
						return
					}
					if !waitContext(cycleContext, randomDuration(schedule.JitterMin, schedule.JitterMax)) {
						return
					}
					row := canonical[index]
					results <- outcome{row, isolatedProbe(cycleContext, row, targets)}
				}
			}
		}()
	}
dispatch:
	for index := range canonical {
		select {
		case <-cycleContext.Done():
			break dispatch
		case jobs <- index:
		}
		if schedule.BatchSize > 0 && (index+1)%schedule.BatchSize == 0 {
			if !waitContext(cycleContext, schedule.BatchPause) {
				break dispatch
			}
		}
	}
	close(jobs)
	group.Wait()
	close(results)
	byConnection := map[key]result{}
	for value := range results {
		byConnection[key{value.row.PanelID, value.row.ConnectionID}] = value.value
	}
	output := []map[string]any{}
	for _, source := range rows {
		value, found := byConnection[key{source.Config.PanelID, source.Config.ConnectionID}]
		if !found {
			value = result{Status: "not_run", Error: "probe cycle ended before execution"}
		}
		output = append(output, resultMap(value, source.Config))
	}
	return output
}

func rewriteOutboundAddress(row inputConfig, address string) (inputConfig, error) {
	var outbound map[string]any
	if err := json.Unmarshal(row.Outbound, &outbound); err != nil {
		return row, err
	}
	settings, _ := outbound["settings"].(map[string]any)
	if settings == nil {
		return row, errors.New("outbound has no settings")
	}
	updated := false
	for _, key := range []string{"vnext", "servers"} {
		values, _ := settings[key].([]any)
		if len(values) == 0 {
			continue
		}
		server, _ := values[0].(map[string]any)
		if server == nil {
			continue
		}
		server["address"] = address
		updated = true
		break
	}
	if !updated {
		return row, errors.New("outbound has no rewritable destination")
	}
	payload, err := json.Marshal(outbound)
	if err != nil {
		return row, err
	}
	row.Outbound = payload
	return row, nil
}

func probeCandidates(tests []candidateXrayTest, rows []subscriptionRow,
	controls []map[string]any, targets []string, schedule probeSchedule) []map[string]any {
	type connectionKey struct{ panel, connection string }
	controlStatus := map[connectionKey]string{}
	for _, value := range controls {
		controlStatus[connectionKey{
			fmt.Sprint(value["panel_id"]), fmt.Sprint(value["connection_id"]),
		}] = fmt.Sprint(value["status"])
	}
	byEndpoint := map[string][]inputConfig{}
	for _, row := range rows {
		key := fmt.Sprintf("%s\x00%s\x00%d", row.Config.PanelID,
			strings.ToLower(row.Config.EndpointHost), row.Config.EndpointPort)
		byEndpoint[key] = append(byEndpoint[key], row.Config)
	}
	candidates := []subscriptionRow{}
	metadata := map[string]map[string]any{}
	for _, test := range tests {
		for selectorIndex, selector := range test.Selectors {
			key := fmt.Sprintf("%s\x00%s\x00%d", selector.PanelID,
				strings.ToLower(selector.EndpointHost), selector.EndpointPort)
			matches := byEndpoint[key]
			if len(matches) == 0 {
				continue
			}
			source := matches[0]
			status := controlStatus[connectionKey{source.PanelID, source.ConnectionID}]
			if status != "ok" {
				continue
			}
			candidate, err := rewriteOutboundAddress(source, test.CandidateAddress)
			if err != nil {
				continue
			}
			candidate.ConfigID = fmt.Sprintf("candidate:%s:%d", test.TestID, selectorIndex)
			candidate.ConnectionID = candidate.ConfigID
			candidates = append(candidates, subscriptionRow{Config: candidate})
			metadata[candidate.ConfigID] = map[string]any{
				"test_id": test.TestID, "zone_id": test.ZoneID,
				"candidate_address": test.CandidateAddress,
				"generation":        test.Generation, "control_status": status,
				"source_panel_id":      source.PanelID,
				"source_connection_id": source.ConnectionID,
				"source_endpoint_host": source.EndpointHost,
				"source_endpoint_port": source.EndpointPort,
			}
		}
	}
	results := probeSubscriptions(candidates, targets, schedule)
	for _, value := range results {
		for key, detail := range metadata[fmt.Sprint(value["config_id"])] {
			value[key] = detail
		}
	}
	return results
}

func candidateControlSubscriptions(tests []candidateXrayTest, rows []subscriptionRow) []subscriptionRow {
	wanted := map[string]bool{}
	for _, test := range tests {
		for _, selector := range test.Selectors {
			wanted[fmt.Sprintf("%s\x00%s\x00%d", selector.PanelID,
				strings.ToLower(selector.EndpointHost), selector.EndpointPort)] = true
		}
	}
	seen := map[string]bool{}
	result := []subscriptionRow{}
	for _, row := range rows {
		key := fmt.Sprintf("%s\x00%s\x00%d", row.Config.PanelID,
			strings.ToLower(row.Config.EndpointHost), row.Config.EndpointPort)
		connectionKey := row.Config.PanelID + "\x00" + row.Config.ConnectionID
		if wanted[key] && !seen[connectionKey] {
			seen[connectionKey] = true
			result = append(result, row)
		}
	}
	return result
}

func unavailableRows(rows []subscriptionRow, message string) []map[string]any {
	output := make([]map[string]any, 0, len(rows))
	for _, source := range rows {
		value := rowMap(source)
		value["status"] = "unavailable"
		value["error"] = message
		output = append(output, value)
	}
	return output
}

func postReport(options reporterOptions, body map[string]any) (map[string]any, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodPost, options.Root+"/api/v1/reachability/report", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "O3-Probe/1")
	if authorization := options.authorization(); authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	response, err := controlHTTPClient(30 * time.Second).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	responsePayload, _ := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("report returned HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(responsePayload)))
	}
	var result map[string]any
	if err := json.Unmarshal(responsePayload, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func maybeSelfUpdate(options reporterOptions) map[string]any {
	status := map[string]any{"current": probeVersion, "state": "current"}
	request, err := http.NewRequest(http.MethodGet, options.Root+"/api/v1/probe-release", nil)
	if err != nil {
		status["state"] = "failed"
		status["error"] = err.Error()
		return status
	}
	request.Header.Set("Authorization", options.authorization())
	response, err := controlHTTPClient(30 * time.Second).Do(request)
	if err != nil {
		status["state"] = "deferred"
		status["error"] = err.Error()
		return status
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		status["state"] = "deferred"
		status["error"] = fmt.Sprintf("manifest HTTP %d", response.StatusCode)
		return status
	}
	var release probeRelease
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&release) != nil || release.Release == "" {
		status["state"] = "failed"
		status["error"] = "invalid release manifest"
		return status
	}
	status["desired"] = release.Release
	architecture := runtime.GOARCH
	if architecture == "arm" {
		architecture = "armv7"
	}
	expected := release.Binaries[architecture]
	if expected == "" {
		status["state"] = "deferred"
		status["error"] = "architecture unavailable"
		return status
	}
	if release.SignatureAlgorithm != "hmac-sha256-v1" {
		status["state"] = "failed"
		status["error"] = "unsupported release signature"
		return status
	}
	signedPayload := release.Release + "\n" + architecture + "\n" + expected
	mac := hmac.New(sha256.New, []byte(options.ProbeSecret))
	_, _ = mac.Write([]byte(signedPayload))
	providedSignature, decodeErr := hex.DecodeString(release.Signatures[architecture])
	if decodeErr != nil || !hmac.Equal(mac.Sum(nil), providedSignature) {
		status["state"] = "failed"
		status["error"] = "release signature verification failed"
		return status
	}
	if executable, executableErr := os.Executable(); executableErr == nil {
		if currentPayload, readErr := os.ReadFile(executable); readErr == nil &&
			fmt.Sprintf("%x", sha256.Sum256(currentPayload)) == expected {
			return status
		}
	}
	binaryRequest, _ := http.NewRequest(http.MethodGet,
		options.Root+"/api/v1/probe-release/"+architecture, nil)
	binaryRequest.Header.Set("Authorization", options.authorization())
	binaryResponse, err := controlHTTPClient(90 * time.Second).Do(binaryRequest)
	if err != nil {
		status["state"] = "deferred"
		status["error"] = err.Error()
		return status
	}
	defer binaryResponse.Body.Close()
	if binaryResponse.StatusCode != http.StatusOK {
		status["state"] = "failed"
		status["error"] = fmt.Sprintf("binary HTTP %d", binaryResponse.StatusCode)
		return status
	}
	payload, err := io.ReadAll(io.LimitReader(binaryResponse.Body, 64<<20))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(payload)) != expected {
		status["state"] = "failed"
		status["error"] = "release digest mismatch"
		return status
	}
	executable, err := os.Executable()
	if err != nil {
		status["state"] = "failed"
		status["error"] = err.Error()
		return status
	}
	candidate := executable + ".candidate"
	if err := atomicWrite(candidate, payload, 0o755); err != nil {
		status["state"] = "failed"
		status["error"] = err.Error()
		return status
	}
	check := exec.Command(candidate, "version")
	output, err := check.Output()
	if err != nil || strings.TrimSpace(string(output)) != release.Release {
		_ = os.Remove(candidate)
		status["state"] = "failed"
		status["error"] = "candidate health verification failed"
		return status
	}
	previous := executable + ".previous"
	_ = os.Remove(previous)
	if err := os.Rename(executable, previous); err != nil {
		_ = os.Remove(candidate)
		status["state"] = "failed"
		status["error"] = err.Error()
		return status
	}
	if err := os.Rename(candidate, executable); err != nil {
		_ = os.Rename(previous, executable)
		status["state"] = "rolled_back"
		status["error"] = err.Error()
		return status
	}
	status["state"] = "promoted"
	return status
}

type spoolDeliveryState struct {
	EvictedTotal                int64 `json:"evicted_total"`
	ReplayedTotal               int64 `json:"replayed_total"`
	ConsecutiveDeliveryFailures int64 `json:"consecutive_delivery_failures"`
	LastReplayAtMS              int64 `json:"last_replay_at_ms"`
	LastDeliveryFailureAtMS     int64 `json:"last_delivery_failure_at_ms"`
	LastReplayBatchTotal        int64 `json:"last_replay_batch_total"`
	LastReplayBatchCompleted    int64 `json:"last_replay_batch_completed"`
}

func spoolStatePath(options reporterOptions) string {
	return filepath.Join(options.SpoolDir, ".delivery-state")
}

func loadSpoolDeliveryState(options reporterOptions) spoolDeliveryState {
	value := spoolDeliveryState{}
	payload, err := os.ReadFile(spoolStatePath(options))
	if err == nil {
		_ = json.Unmarshal(payload, &value)
	}
	return value
}

func saveSpoolDeliveryState(options reporterOptions, value spoolDeliveryState) {
	payload, err := json.Marshal(value)
	if err == nil {
		_ = atomicWrite(spoolStatePath(options), append(payload, '\n'), 0o600)
	}
}

func spoolSnapshot(options reporterOptions) map[string]any {
	entries, _ := os.ReadDir(options.SpoolDir)
	var queued, queuedBytes int64
	var oldest time.Time
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		queued++
		queuedBytes += info.Size()
		if oldest.IsZero() || info.ModTime().Before(oldest) {
			oldest = info.ModTime()
		}
	}
	state := loadSpoolDeliveryState(options)
	oldestAge := int64(0)
	if !oldest.IsZero() {
		oldestAge = max(0, int64(time.Since(oldest).Seconds()))
	}
	usage := float64(0)
	if options.SpoolBytes > 0 {
		usage = float64(queuedBytes) * 100 / float64(options.SpoolBytes)
	}
	return map[string]any{
		"max_bytes": options.SpoolBytes, "queued_reports": queued,
		"queued_bytes": queuedBytes, "usage_percent": roundedMS(time.Duration(usage * float64(time.Millisecond))),
		"oldest_age_seconds": oldestAge, "replay_pending": queued,
		"replayed_total": state.ReplayedTotal, "last_replay_at_ms": state.LastReplayAtMS,
		"last_replay_batch_total":       state.LastReplayBatchTotal,
		"last_replay_batch_completed":   state.LastReplayBatchCompleted,
		"evicted_total":                 state.EvictedTotal,
		"consecutive_delivery_failures": state.ConsecutiveDeliveryFailures,
		"last_delivery_failure_at_ms":   state.LastDeliveryFailureAtMS,
	}
}

func enforceSpoolLimit(options reporterOptions) {
	directory, maximumBytes := options.SpoolDir, options.SpoolBytes
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	type spoolEntry struct {
		path     string
		modified time.Time
		size     int64
	}
	values := []spoolEntry{}
	var total int64
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		values = append(values, spoolEntry{filepath.Join(directory, entry.Name()), info.ModTime(), info.Size()})
		total += info.Size()
	}
	sort.Slice(values, func(i, j int) bool { return values[i].modified.Before(values[j].modified) })
	removed := int64(0)
	for _, value := range values {
		if total <= maximumBytes {
			break
		}
		if os.Remove(value.path) == nil {
			total -= value.size
			removed++
		}
	}
	if removed > 0 {
		state := loadSpoolDeliveryState(options)
		state.EvictedTotal += removed
		saveSpoolDeliveryState(options, state)
	}
}

func spoolReport(options reporterOptions, body map[string]any) (string, error) {
	if err := os.MkdirAll(options.SpoolDir, 0o700); err != nil {
		return "", err
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	random := make([]byte, 4)
	_, _ = rand.Read(random)
	name := fmt.Sprintf("%020d-%x.json", time.Now().UnixNano(), random)
	path := filepath.Join(options.SpoolDir, name)
	if err := atomicWrite(path, append(payload, '\n'), 0o600); err != nil {
		return "", err
	}
	enforceSpoolLimit(options)
	return path, nil
}

func postDurably(options reporterOptions, body map[string]any) (map[string]any, error) {
	body["probe_spool"] = spoolSnapshot(options)
	path, err := spoolReport(options, body)
	if err != nil {
		return nil, fmt.Errorf("spool report: %w", err)
	}
	response, err := postReport(options, body)
	if err != nil {
		state := loadSpoolDeliveryState(options)
		state.ConsecutiveDeliveryFailures++
		state.LastDeliveryFailureAtMS = time.Now().UnixMilli()
		saveSpoolDeliveryState(options, state)
		return nil, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return response, fmt.Errorf("remove acknowledged report: %w", err)
	}
	state := loadSpoolDeliveryState(options)
	state.ConsecutiveDeliveryFailures = 0
	saveSpoolDeliveryState(options, state)
	return response, nil
}

func flushSpool(options reporterOptions) error {
	entries, err := os.ReadDir(options.SpoolDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	pending := int64(0)
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			pending++
		}
	}
	state := loadSpoolDeliveryState(options)
	state.LastReplayBatchTotal = pending
	state.LastReplayBatchCompleted = 0
	saveSpoolDeliveryState(options, state)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(options.SpoolDir, entry.Name())
		payload, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var body map[string]any
		if err := json.Unmarshal(payload, &body); err != nil {
			_ = os.Rename(path, path+".invalid")
			continue
		}
		body["replayed"] = true
		body["replayed_at_ms"] = time.Now().UnixMilli()
		if _, err := postReport(options, body); err != nil {
			state.ConsecutiveDeliveryFailures++
			state.LastDeliveryFailureAtMS = time.Now().UnixMilli()
			saveSpoolDeliveryState(options, state)
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		state.ReplayedTotal++
		state.LastReplayBatchCompleted++
		state.LastReplayAtMS = time.Now().UnixMilli()
		state.ConsecutiveDeliveryFailures = 0
		saveSpoolDeliveryState(options, state)
	}
	return nil
}

func probeReleaseState(options reporterOptions) map[string]any {
	payload, err := os.ReadFile(options.StatePath + ".release")
	if err != nil {
		return nil
	}
	var value map[string]any
	if json.Unmarshal(payload, &value) != nil {
		return nil
	}
	return value
}

func runReporter(arguments []string) error {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	options := reporterOptions{}
	flags.StringVar(&options.Root, "root", envOr("O3_PROBE_URL", defaultProbeRoot), "O3 controller root URL")
	flags.StringVar(&options.VantageID, "vantage-id", envOr("O3_VANTAGE_ID", defaultVantageID), "probe vantage ID")
	flags.StringVar(&options.ProbeSecret, "probe-secret", envOr("O3_PROBE_SECRET", ""), "probe vantage secret")
	flags.StringVar(&options.CachePath, "cache", envOr("O3_PROBE_CONFIG_CACHE", "/tmp/o3-vantage-config.json"), "config cache path")
	flags.StringVar(&options.StatePath, "state", envOr("O3_XRAY_PROBE_STATE", "/tmp/o3-xray-probe-state.json"), "Xray interval state path")
	flags.BoolVar(&options.NoPost, "no-post", false, "build the report but do not submit it")
	flags.StringVar(&options.OutputPath, "output", "", "optional local report output path")
	flags.IntVar(&options.Workers, "workers", 3, "concurrent per-config Xray probes (1-4)")
	flags.StringVar(&options.ModemURL, "modem-url", envOr("O3_MODEM_URL", ""), "optional local Alcatel modem URL")
	flags.StringVar(&options.ModemKey, "modem-request-key", envOr("O3_MODEM_REQUEST_KEY", ""), "optional Alcatel request verification key")
	flags.StringVar(&options.SpoolDir, "spool-dir", envOr("O3_PROBE_SPOOL_DIR", "/var/lib/o3-probe/spool"), "durable report spool")
	flags.Int64Var(&options.SpoolBytes, "spool-bytes", 16<<20, "maximum durable spool bytes")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	options.Root = strings.TrimSuffix(options.Root, "/")
	if !options.NoPost {
		_ = flushSpool(options)
	}
	cycleStarted := time.Now()
	config, controller, err := loadReporterConfig(options)
	if err != nil {
		return err
	}
	network := networkControls(controller)
	// O3 node addresses must never be exposed by administrative probes from an
	// Iranian vantage. General DNS/web/canary controls above remain enabled;
	// customer-path evidence below is exclusively generated through Xray.
	zoneRows := []map[string]any{}
	xrayRows := []map[string]any{}
	candidateRows := []map[string]any{}
	interval := config.XrayIntervalSeconds
	if interval <= 0 {
		interval = 120
	}
	state := loadProbeState(options.StatePath)
	schedule := scheduleForCycle(options.Workers, network, state)
	cycleState := "idle"
	expectedConfigs := 0
	completedConfigs := 0
	if xrayDue(state, interval) {
		nowWallMS := time.Now().UnixMilli()
		nowUptimeMS := systemUptimeMS()
		bootID := systemBootID()
		if state.BootID != bootID {
			state.CycleSequence = 0
			state.CompletedUptimeMS = 0
		}
		state.BootID = bootID
		state.CycleSequence++
		state.CycleState = "started"
		state.CycleStartedWallMS = nowWallMS
		state.CycleStartedUptimeMS = nowUptimeMS
		state.CompletedWallMS = 0
		state.CompletedUptimeMS = 0
		saveProbeState(options.StatePath, state)
		if !options.NoPost {
			startedBody := map[string]any{
				"vantage_id": options.VantageID, "checked_at_ms": nowWallMS,
				"address_family": "ipv4", "duration_ms": roundedMS(time.Since(cycleStarted)),
				"network": network, "results": zoneRows, "xray_results": xrayRows,
				"candidate_xray_results": candidateRows,
			}
			for key, value := range cycleMetadata(
				state, interval, "started", nowWallMS, nowUptimeMS, 0, 0,
			) {
				startedBody[key] = value
			}
			// A lost start acknowledgement must not prevent the authoritative
			// completion from being collected and delivered later in this run.
			_, _ = postDurably(options, startedBody)
		}
		executable, controls := fetchSubscriptions(config)
		expectedConfigs = len(executable) + len(controls)
		for _, row := range controls {
			xrayRows = append(xrayRows, rowMap(row))
		}
		targets := append([]string{}, config.XrayTargets...)
		if len(targets) == 0 && strings.TrimSpace(config.XrayDelayTestURL) != "" {
			targets = append(targets, strings.TrimSpace(config.XrayDelayTestURL))
		}
		for _, fallback := range defaultConnectivityTargets() {
			targets = append(targets, fallback)
		}
		targets = splitTargets(strings.Join(targets, ","))
		// Candidate readiness is the priority lane: complete it before the full
		// subscription fleet so an urgent promotion never waits behind minutes
		// of ordinary monitoring work.
		candidateControls := probeSubscriptions(
			candidateControlSubscriptions(config.CandidateXrayTests, executable), targets, schedule,
		)
		candidateRows = probeCandidates(
			config.CandidateXrayTests, executable, candidateControls, targets, schedule,
		)
		if !options.NoPost && len(candidateRows) > 0 {
			// Candidate evidence has its own priority lane and is intentionally
			// independent of the long full-subscription lifecycle. It contains no
			// active-route rows, so it can advance promotion readiness without
			// changing current path counters or replacing the current snapshot.
			candidateCheckedAt := time.Now().UnixMilli()
			_, _ = postDurably(options, map[string]any{
				"vantage_id": options.VantageID, "checked_at_ms": candidateCheckedAt,
				"address_family": "ipv4", "duration_ms": roundedMS(time.Since(cycleStarted)),
				"network": network, "results": zoneRows, "xray_results": []map[string]any{},
				"candidate_xray_results": candidateRows, "xray_results_mode": "delta",
				"probe_version": probeVersion,
			})
		}
		const checkpointSize = 24
		for start := 0; start < len(executable); start += checkpointSize {
			end := min(len(executable), start+checkpointSize)
			batch := probeSubscriptions(executable[start:end], targets, schedule)
			xrayRows = append(xrayRows, batch...)
			if !options.NoPost {
				now := time.Now().UnixMilli()
				checkpoint := map[string]any{
					"vantage_id": options.VantageID, "checked_at_ms": now,
					"address_family": "ipv4", "duration_ms": roundedMS(time.Since(cycleStarted)),
					"network": network, "results": zoneRows, "xray_results": batch,
					"candidate_xray_results": candidateRows, "xray_results_mode": "delta",
				}
				for key, value := range cycleMetadata(state, interval, "running", now,
					systemUptimeMS(), expectedConfigs, len(xrayRows)) {
					checkpoint[key] = value
				}
				_, _ = postDurably(options, checkpoint)
			}
		}
		state.LastFailureRatio = failureRatio(xrayRows)
		state.LastWorkers = schedule.Workers
		if controlsHealthy(network) && state.LastFailureRatio < 0.10 {
			state.ConsecutiveStableRun++
		} else {
			state.ConsecutiveStableRun = 0
		}
		completedConfigs = len(xrayRows)
		markXrayComplete(options.StatePath, &state)
		cycleState = "completed"
	}
	checkedAt := time.Now().UnixMilli()
	reportedUptimeMS := systemUptimeMS()
	canaryOK := false
	for _, row := range network["canaries"].([]map[string]any) {
		canaryOK = canaryOK || row["ok"] == true
	}
	body := map[string]any{
		"vantage_id": options.VantageID, "checked_at_ms": checkedAt,
		"address_family":      "ipv4",
		"duration_ms":         roundedMS(time.Since(cycleStarted)),
		"xray_probe_workers":  schedule.Workers,
		"xray_probe_schedule": schedule.public(),
		"vantage_canary_ok":   canaryOK, "vantage_canaries": network["canaries"],
		"network": network, "results": zoneRows, "xray_results": xrayRows,
		"candidate_xray_results": candidateRows,
		"probe_version":          probeVersion,
		"probe_release_state":    probeReleaseState(options),
	}
	for key, value := range cycleMetadata(
		state, interval, cycleState, checkedAt, reportedUptimeMS,
		expectedConfigs, completedConfigs,
	) {
		body[key] = value
	}
	if device := collectAlcatelModemStatus(options.ModemURL, options.ModemKey); device != nil {
		body["device"] = device
	}
	if options.OutputPath != "" {
		payload, _ := json.MarshalIndent(body, "", "  ")
		if err := atomicWrite(options.OutputPath, append(payload, '\n'), 0o600); err != nil {
			return err
		}
	}
	if options.NoPost {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"checked_at_ms": checkedAt, "zones": len(zoneRows), "xray_results": len(xrayRows),
			"candidate_xray_results": len(candidateRows),
			"status":                 "dry-run", "posted_to_o3": false, "output": options.OutputPath,
		})
	}
	response, err := postDurably(options, body)
	if err != nil {
		return err
	}
	response["checked_at_ms"] = checkedAt
	response["zones"] = len(zoneRows)
	response["xray_results"] = len(xrayRows)
	response["candidate_xray_results"] = len(candidateRows)
	response["release"] = maybeSelfUpdate(options)
	if payload, encodeErr := json.Marshal(response["release"]); encodeErr == nil {
		_ = atomicWrite(options.StatePath+".release", append(payload, '\n'), 0o600)
	}
	return json.NewEncoder(os.Stdout).Encode(response)
}
