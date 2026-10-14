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

	"github.com/xtls/xray-core/core"
)

const (
	defaultProbeRoot = "https://o3.w4r.app/466f203e-97b0-4452-bf3e-8bfeeb8d24c7"
	defaultVantageID = "cellular-primary"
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
	defaultTargets = []string{
		"https://www.google.com/generate_204",
		"https://www.youtube.com/generate_204",
		"https://www.ytimg.com/generate_204",
		"https://abs.twimg.com/favicons/favicon.ico",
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
	XrayIntervalSeconds int                          `json:"xray_interval_seconds"`
}

type reporterOptions struct {
	Root       string
	VantageID  string
	CachePath  string
	StatePath  string
	NoPost     bool
	OutputPath string
	Workers    int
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
	return &http.Client{Transport: transport, Timeout: timeout}
}

func controlHTTPClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	return &http.Client{Transport: transport, Timeout: timeout}
}

func fetchJSON(client *http.Client, endpoint string, destination any) (float64, error) {
	started := time.Now()
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("User-Agent", "O3-Probe/1")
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
	latency, err := fetchJSON(direct, endpoint, &config)
	controller := map[string]any{"ok": err == nil, "latency_ms": latency, "error": nil}
	if err != nil {
		controller["latency_ms"] = nil
		controller["error"] = truncateError(err, 200)
		config = reporterConfig{}
		_, controlErr := fetchJSON(controlHTTPClient(15*time.Second), endpoint, &config)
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
		if _, zonesErr := fetchJSON(controlHTTPClient(15*time.Second), options.Root+"/api/v1/zones", &payload); zonesErr != nil {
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
	connection, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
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
	output, err := exec.CommandContext(ctx, "ping", "-n", "-c", "3", "-W", "2", host).CombinedOutput()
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
	connection, err := net.DialTimeout("udp", net.JoinHostPort(address, "53"), 3*time.Second)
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

func resolveOnce(hosts []string) map[string]string {
	unique := map[string]bool{}
	for _, host := range hosts {
		if host != "" {
			unique[host] = true
		}
	}
	result := map[string]string{}
	var lock sync.Mutex
	semaphore := make(chan struct{}, 12)
	var group sync.WaitGroup
	for host := range unique {
		group.Add(1)
		go func(host string) {
			defer group.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return
			}
			selected := ""
			for _, address := range addresses {
				if address.IP.To4() != nil {
					selected = address.IP.String()
					break
				}
			}
			if selected == "" && len(addresses) > 0 {
				selected = addresses[0].IP.String()
			}
			if selected != "" {
				lock.Lock()
				result[host] = selected
				lock.Unlock()
			}
		}(host)
	}
	group.Wait()
	return result
}

func pinOutbound(row inputConfig, address string) (inputConfig, error) {
	var outbound map[string]any
	if err := json.Unmarshal(row.Outbound, &outbound); err != nil {
		return row, err
	}
	settings, _ := outbound["settings"].(map[string]any)
	var endpoints []any
	if value, ok := settings["vnext"].([]any); ok {
		endpoints = value
	}
	if len(endpoints) == 0 {
		if value, ok := settings["servers"].([]any); ok {
			endpoints = value
		}
	}
	if len(endpoints) == 0 {
		return row, errors.New("outbound has no endpoint")
	}
	endpoint, ok := endpoints[0].(map[string]any)
	if !ok {
		return row, errors.New("outbound endpoint is invalid")
	}
	endpoint["address"] = address
	payload, err := json.Marshal(outbound)
	row.Outbound = payload
	return row, err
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

func probeSubscriptions(rows []subscriptionRow, targets []string, workers int) []map[string]any {
	// Match the legacy reporter's safety bound. Subscription controls remain
	// visible, while no cycle can execute more than 500 proxy configurations.
	if len(rows) > 500 {
		rows = rows[:500]
	}
	hosts := []string{}
	for _, row := range rows {
		hosts = append(hosts, row.Config.EndpointHost)
	}
	for _, target := range targets {
		if parsed, err := url.Parse(target); err == nil {
			hosts = append(hosts, parsed.Hostname())
		}
	}
	resolved := resolveOnce(hosts)
	targetDials := map[string]string{}
	for _, target := range targets {
		if parsed, err := url.Parse(target); err == nil {
			targetDials[parsed.Hostname()] = resolved[parsed.Hostname()]
		}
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
		if address := resolved[value.EndpointHost]; address != "" {
			if pinned, err := pinOutbound(value, address); err == nil {
				value = pinned
			}
		}
		value.ConfigID = value.ConnectionID
		canonical = append(canonical, value)
	}
	configuration, tags, err := runtimeConfig(canonical)
	if err != nil {
		return unavailableRows(rows, "probe runtime config failed: "+err.Error())
	}
	instance, err := core.StartInstance("json", configuration)
	if err != nil {
		return unavailableRows(rows, "probe runtime failed: "+err.Error())
	}
	type outcome struct {
		row   inputConfig
		value result
	}
	jobs := make(chan int)
	results := make(chan outcome)
	var group sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	if workers > 5 {
		workers = 5
	}
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				results <- outcome{canonical[index], probe(instance, tags[index], canonical[index], targets, targetDials, 12*time.Second)}
			}
		}()
	}
	go func() {
		for index := range canonical {
			jobs <- index
		}
		close(jobs)
		group.Wait()
		close(results)
	}()
	byConnection := map[key]result{}
	for value := range results {
		byConnection[key{value.row.PanelID, value.row.ConnectionID}] = value.value
	}
	_ = instance.Close()
	output := []map[string]any{}
	for _, source := range rows {
		output = append(output, resultMap(byConnection[key{source.Config.PanelID, source.Config.ConnectionID}], source.Config))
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
	flags.StringVar(&options.CachePath, "cache", envOr("O3_PROBE_CONFIG_CACHE", "/tmp/o3-vantage-config.json"), "config cache path")
	flags.StringVar(&options.StatePath, "state", envOr("O3_XRAY_PROBE_STATE", "/tmp/o3-xray-probe-state.json"), "Xray interval state path")
	flags.BoolVar(&options.NoPost, "no-post", false, "build the report but do not submit it")
	flags.StringVar(&options.OutputPath, "output", "", "optional local report output path")
	flags.IntVar(&options.Workers, "workers", 5, "concurrent Xray probes (1-5)")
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
		targets := config.XrayTargets
		if len(targets) == 0 {
			targets = defaultTargets
		}
		xrayRows = append(xrayRows, probeSubscriptions(executable, targets, options.Workers)...)
		markXrayComplete(options.StatePath)
	}
	checkedAt := time.Now().UnixMilli()
	canaryOK := false
	for _, row := range network["canaries"].([]map[string]any) {
		canaryOK = canaryOK || row["ok"] == true
	}
	body := map[string]any{
		"vantage_id": options.VantageID, "checked_at_ms": checkedAt,
		"duration_ms": roundedMS(time.Since(cycleStarted)), "xray_probe_workers": options.Workers,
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
