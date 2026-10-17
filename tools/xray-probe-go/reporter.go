package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultProbeRoot = "https://o3.w4r.app/466f203e-97b0-4452-bf3e-8bfeeb8d24c7"
	defaultVantageID = "cellular-primary"
	defaultDelayURL  = "https://www.gstatic.com/generate_204"
)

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

type dataPlaneTarget struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	PanelID    string `json:"panel_id,omitempty"`
	HostID     string `json:"host_id,omitempty"`
	TargetRole string `json:"target_role,omitempty"`
}

type reporterConfig struct {
	GeneratedAtMS       int64                        `json:"generated_at_ms"`
	Panels              []monitoredPanel             `json:"panels"`
	Zones               []map[string]any             `json:"zones"`
	ZoneTargets         map[string][]dataPlaneTarget `json:"zone_targets"`
	XrayTargets         []string                     `json:"xray_targets"`
	XrayDelayTestURL    string                       `json:"xray_delay_test_url"`
	XrayIntervalSeconds int                          `json:"xray_interval_seconds"`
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
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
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

func tcpProbe(host string, port int, timeout time.Duration) (bool, *float64, string) {
	started := time.Now()
	connection, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, nil, truncateError(err, 250)
	}
	connection.Close()
	latency := roundedMS(time.Since(started))
	return true, &latency, ""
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

func sshProbe(host string) (bool, any, string) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	arguments := []string{
		"-4",
		"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1",
		"-o", "ProxyCommand=none", "-o", "ProxyJump=none", "-o", "ControlMaster=no",
		"-o", "ControlPath=none", "-o", "StrictHostKeyChecking=accept-new",
		"root@" + host, "true",
	}
	output, err := exec.CommandContext(ctx, "ssh", arguments...).CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message == "" {
			message = truncateError(err, 250)
		}
		if len(message) > 250 {
			message = message[len(message)-250:]
		}
		return false, nil, message
	}
	return true, roundedMS(time.Since(started)), ""
}

func dataPlaneProbe(targets []dataPlaneTarget) (any, []map[string]any) {
	if len(targets) == 0 {
		return nil, []map[string]any{}
	}
	rows := make([]map[string]any, len(targets))
	semaphore := make(chan struct{}, 3)
	var group sync.WaitGroup
	for index, target := range targets {
		group.Add(1)
		go func(index int, target dataPlaneTarget) {
			defer group.Done()
			semaphore <- struct{}{}
			ok, latency, errorText := tcpProbe(target.Host, target.Port, 5*time.Second)
			<-semaphore
			role := target.TargetRole
			if role == "" {
				role = "active-ingress"
			}
			rows[index] = map[string]any{
				"host": target.Host, "port": target.Port, "panel_id": target.PanelID,
				"host_id": target.HostID, "target_role": role, "ok": ok,
				"latency_ms": latency, "error": nullableString(errorText),
			}
		}(index, target)
	}
	group.Wait()
	anyOK := false
	for _, row := range rows {
		anyOK = anyOK || row["ok"] == true
	}
	return anyOK, rows
}

func zoneString(zone map[string]any, key string) string {
	return strings.TrimSpace(fmt.Sprint(zone[key]))
}

func probeZone(zone map[string]any, targets map[string][]dataPlaneTarget) map[string]any {
	zoneID := zoneString(zone, "zone_id")
	apiURL, _ := url.Parse(zoneString(zone, "api_url"))
	host := apiURL.Hostname()
	if host == "" {
		host = zoneString(zone, "observed_ipv4")
	}
	if host == "" {
		host = zoneString(zone, "address")
	}
	agentPort := 63003
	if value, err := strconv.Atoi(apiURL.Port()); err == nil {
		agentPort = value
	}
	type sshValue struct {
		ok      bool
		latency any
		error   string
	}
	type tcpValue struct {
		ok    bool
		error string
	}
	type icmpValue struct {
		ok, loss, latency any
		error             string
	}
	sshChannel := make(chan sshValue, 1)
	agentChannel := make(chan tcpValue, 1)
	icmpChannel := make(chan icmpValue, 1)
	pathChannel := make(chan struct {
		ok   any
		rows []map[string]any
	}, 1)
	go func() { ok, latency, err := sshProbe(host); sshChannel <- sshValue{ok, latency, err} }()
	go func() { ok, _, err := tcpProbe(host, agentPort, 5*time.Second); agentChannel <- tcpValue{ok, err} }()
	go func() { ok, loss, latency, err := icmpProbe(host); icmpChannel <- icmpValue{ok, loss, latency, err} }()
	go func() {
		ok, rows := dataPlaneProbe(targets[zoneID])
		pathChannel <- struct {
			ok   any
			rows []map[string]any
		}{ok, rows}
	}()
	ssh := <-sshChannel
	agent := <-agentChannel
	icmp := <-icmpChannel
	path := <-pathChannel
	errorText := ssh.error
	if errorText == "" {
		errorText = agent.error
	}
	if errorText == "" {
		errorText = icmp.error
	}
	return map[string]any{
		"zone_id": zoneID, "ssh_ok": ssh.ok, "agent_ok": agent.ok,
		"latency_ms": ssh.latency, "error": nullableString(errorText),
		"icmp_ok": icmp.ok, "packet_loss_pct": icmp.loss,
		"icmp_latency_ms": icmp.latency, "data_plane_ok": path.ok,
		"data_plane_targets": path.rows,
	}
}

func xrayDue(path string, interval int) bool {
	payload, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	var state struct {
		CompletedAt float64 `json:"completed_at"`
	}
	if json.Unmarshal(payload, &state) != nil {
		return true
	}
	return float64(time.Now().UnixNano())/1e9-state.CompletedAt >= float64(interval)
}

func markXrayComplete(path string) {
	payload, _ := json.Marshal(map[string]any{"completed_at": float64(time.Now().UnixNano()) / 1e9})
	_ = atomicWrite(path, payload, 0o600)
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
	reporterProbeHardTimeout    = 16 * time.Second
	reporterProbeCycleBudget    = 210 * time.Second
)

func isolatedProbe(ctx context.Context, row inputConfig, target string) result {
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
		probeContext, executable, "probe-one", "--target", target,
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

func probeSubscriptions(rows []subscriptionRow, target string, workers int) []map[string]any {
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
	cycleContext, cancelCycle := context.WithTimeout(context.Background(), reporterProbeCycleBudget)
	defer cancelCycle()
	jobs := make(chan int, len(canonical))
	results := make(chan outcome, len(canonical))
	var group sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	if workers > 4 {
		workers = 4
	}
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
					row := canonical[index]
					results <- outcome{row, isolatedProbe(cycleContext, row, target)}
				}
			}
		}()
	}
	for index := range canonical {
		jobs <- index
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
			value = result{Status: "unavailable", Error: "probe cycle deadline exceeded before execution"}
		}
		output = append(output, resultMap(value, source.Config))
	}
	return output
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
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	options.Root = strings.TrimSuffix(options.Root, "/")
	cycleStarted := time.Now()
	config, controller, err := loadReporterConfig(options)
	if err != nil {
		return err
	}
	network := networkControls(controller)
	zoneRows := make([]map[string]any, len(config.Zones))
	semaphore := make(chan struct{}, 16)
	var group sync.WaitGroup
	for index, zone := range config.Zones {
		group.Add(1)
		go func(index int, zone map[string]any) {
			defer group.Done()
			semaphore <- struct{}{}
			zoneRows[index] = probeZone(zone, config.ZoneTargets)
			<-semaphore
		}(index, zone)
	}
	group.Wait()
	xrayRows := []map[string]any{}
	interval := config.XrayIntervalSeconds
	if interval <= 0 {
		interval = 120
	}
	if xrayDue(options.StatePath, interval) {
		executable, controls := fetchSubscriptions(config)
		for _, row := range controls {
			xrayRows = append(xrayRows, rowMap(row))
		}
		target := strings.TrimSpace(config.XrayDelayTestURL)
		if target == "" {
			target = defaultDelayURL
		}
		xrayRows = append(xrayRows, probeSubscriptions(executable, target, options.Workers)...)
		markXrayComplete(options.StatePath)
	}
	checkedAt := time.Now().UnixMilli()
	canaryOK := false
	for _, row := range network["canaries"].([]map[string]any) {
		canaryOK = canaryOK || row["ok"] == true
	}
	body := map[string]any{
		"vantage_id": options.VantageID, "checked_at_ms": checkedAt,
		"address_family": "ipv4",
		"duration_ms":    roundedMS(time.Since(cycleStarted)), "xray_probe_workers": options.Workers,
		"vantage_canary_ok": canaryOK, "vantage_canaries": network["canaries"],
		"network": network, "results": zoneRows, "xray_results": xrayRows,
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
			"status": "dry-run", "posted_to_o3": false, "output": options.OutputPath,
		})
	}
	response, err := postReport(options, body)
	if err != nil {
		return err
	}
	response["checked_at_ms"] = checkedAt
	response["zones"] = len(zoneRows)
	response["xray_results"] = len(xrayRows)
	return json.NewEncoder(os.Stdout).Encode(response)
}
