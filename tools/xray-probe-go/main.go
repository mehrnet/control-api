package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

type inputConfig struct {
	PanelID           string          `json:"panel_id"`
	ConfigID          string          `json:"config_id"`
	ConnectionID      string          `json:"connection_id"`
	Remark            string          `json:"remark"`
	Protocol          string          `json:"protocol"`
	Transport         string          `json:"transport"`
	Security          string          `json:"security"`
	EndpointHost      string          `json:"endpoint_host"`
	EndpointPort      int             `json:"endpoint_port"`
	SubscriptionIndex int             `json:"subscription_index"`
	Outbound          json.RawMessage `json:"outbound"`
}

type inputDocument struct {
	Configs     []inputConfig     `json:"configs"`
	Targets     []string          `json:"targets"`
	TargetDials map[string]string `json:"target_dials"`
}

type attempt struct {
	TargetURL string    `json:"target_url"`
	Error     string    `json:"error,omitempty"`
	SamplesMS []float64 `json:"samples_ms,omitempty"`
}

type result struct {
	PanelID           string    `json:"panel_id"`
	ConfigID          string    `json:"config_id"`
	ConnectionID      string    `json:"connection_id"`
	Remark            string    `json:"remark"`
	Protocol          string    `json:"protocol"`
	Transport         string    `json:"transport"`
	Security          string    `json:"security"`
	EndpointHost      string    `json:"endpoint_host"`
	EndpointPort      int       `json:"endpoint_port"`
	SubscriptionIndex int       `json:"subscription_index"`
	Status            string    `json:"status"`
	TargetURL         string    `json:"target_url,omitempty"`
	ColdTTFBMS        float64   `json:"cold_ttfb_ms,omitempty"`
	WarmTTFBMS        float64   `json:"warm_ttfb_ms,omitempty"`
	WarmSamplesMS     []float64 `json:"warm_samples_ms,omitempty"`
	ReusedSamples     int       `json:"reused_samples,omitempty"`
	LatencySemantics  string    `json:"latency_semantics,omitempty"`
	Error             string    `json:"error,omitempty"`
	TargetAttempts    []attempt `json:"target_attempts,omitempty"`
}

func roundedMS(duration time.Duration) float64 {
	return float64(duration.Microseconds()) / 1000
}

func median(values []float64) float64 {
	copyValues := append([]float64(nil), values...)
	sort.Float64s(copyValues)
	if len(copyValues)%2 == 1 {
		return copyValues[len(copyValues)/2]
	}
	middle := len(copyValues) / 2
	return (copyValues[middle-1] + copyValues[middle]) / 2
}

func runtimeConfig(rows []inputConfig) ([]byte, []string, error) {
	outbounds := make([]any, 0, len(rows))
	tags := make([]string, 0, len(rows))
	for index, row := range rows {
		var value map[string]any
		if err := json.Unmarshal(row.Outbound, &value); err != nil {
			return nil, nil, fmt.Errorf("decode outbound %d: %w", index, err)
		}
		tag := fmt.Sprintf("probe-%d", index)
		value["tag"] = tag
		outbounds = append(outbounds, value)
		tags = append(tags, tag)
	}
	payload, err := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": outbounds,
	})
	return payload, tags, err
}

func measureTarget(instance *core.Instance, outboundTag, target, targetDial string, timeout time.Duration) (float64, []float64, int, error) {
	parsedTarget, err := url.Parse(target)
	if err != nil || parsedTarget.Hostname() == "" {
		return 0, nil, 0, fmt.Errorf("invalid target URL %q", target)
	}
	targetPort := parsedTarget.Port()
	if targetPort == "" {
		targetPort = "443"
	}
	transport := &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     15 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (xnet.Conn, error) {
			if targetDial != "" {
				address = stdnet.JoinHostPort(targetDial, targetPort)
			}
			destination, err := xnet.ParseDestination("tcp:" + address)
			if err != nil {
				return nil, err
			}
			ctx = session.SetForcedOutboundTagToContext(ctx, outboundTag)
			return core.Dial(ctx, instance, destination)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout}
	request := func() (float64, bool, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		reused := false
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target, nil)
		if err != nil {
			return 0, false, err
		}
		req.Header.Set("User-Agent", "O3-Probe/1")
		req.Header.Set("Accept", "*/*")
		started := time.Now()
		response, err := client.Do(req)
		elapsed := roundedMS(time.Since(started))
		if err != nil {
			return 0, reused, err
		}
		_, readErr := io.Copy(io.Discard, response.Body)
		closeErr := response.Body.Close()
		if readErr != nil {
			return 0, reused, readErr
		}
		if closeErr != nil {
			return 0, reused, closeErr
		}
		if response.StatusCode < 200 || response.StatusCode >= 400 {
			return 0, reused, fmt.Errorf("target returned HTTP %d", response.StatusCode)
		}
		return elapsed, reused, nil
	}

	cold, _, err := request()
	if err != nil {
		return 0, nil, 0, err
	}
	time.Sleep(100 * time.Millisecond)
	samples := make([]float64, 0, 3)
	reusedCount := 0
	for index := 0; index < 3; index++ {
		value, reused, err := request()
		if err != nil {
			return cold, samples, reusedCount, err
		}
		if !reused {
			return cold, samples, reusedCount, errors.New("measured request did not reuse the warmed connection")
		}
		reusedCount++
		samples = append(samples, value)
		if index < 2 {
			time.Sleep(75 * time.Millisecond)
		}
	}
	return cold, samples, reusedCount, nil
}

func probe(instance *core.Instance, outboundTag string, row inputConfig, targets []string, targetDials map[string]string, timeout time.Duration) result {
	answer := result{
		PanelID: row.PanelID, ConfigID: row.ConfigID, ConnectionID: row.ConnectionID,
		Remark: row.Remark, Protocol: row.Protocol, Transport: row.Transport,
		Security: row.Security, EndpointHost: row.EndpointHost, EndpointPort: row.EndpointPort,
		SubscriptionIndex: row.SubscriptionIndex, Status: "failed",
	}
	for _, target := range targets {
		parsed, _ := url.Parse(target)
		targetDial := targetDials[parsed.Hostname()]
		cold, samples, reused, err := measureTarget(instance, outboundTag, target, targetDial, timeout)
		entry := attempt{TargetURL: target, SamplesMS: samples}
		if err != nil {
			entry.Error = err.Error()
			answer.TargetAttempts = append(answer.TargetAttempts, entry)
			continue
		}
		answer.Status = "ok"
		answer.TargetURL = target
		answer.ColdTTFBMS = cold
		answer.WarmSamplesMS = samples
		answer.WarmTTFBMS = median(samples)
		answer.ReusedSamples = reused
		answer.LatencySemantics = "embedded_xray_warmup_then_median_of_three"
		return answer
	}
	if len(answer.TargetAttempts) > 0 {
		answer.Error = answer.TargetAttempts[len(answer.TargetAttempts)-1].Error
	} else {
		answer.Error = "no targets configured"
	}
	return answer
}

func main() {
	// Embedded Xray otherwise emits protocol deprecation warnings directly to
	// stdout before our structured reporter result. Keep genuine errors while
	// preserving one clean JSON line per systemd invocation.
	clog.ReplaceWithSeverityLogger(clog.Severity_Error)
	if len(os.Args) > 1 && os.Args[1] == "report" {
		if err := runReporter(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	inputPath := flag.String("input", "", "path to the private comparison input JSON")
	workers := flag.Int("workers", 5, "maximum concurrent embedded Xray instances (1-5)")
	timeout := flag.Duration("timeout", 12*time.Second, "timeout per HTTPS request")
	flag.Parse()
	if *inputPath == "" {
		fmt.Fprintln(os.Stderr, "--input is required")
		os.Exit(2)
	}
	if *workers < 1 || *workers > 5 {
		fmt.Fprintln(os.Stderr, "--workers must be between 1 and 5")
		os.Exit(2)
	}
	payload, err := os.ReadFile(*inputPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var document inputDocument
	if err := json.Unmarshal(payload, &document); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(document.Targets) == 0 {
		fmt.Fprintln(os.Stderr, "no targets configured")
		os.Exit(1)
	}
	configuration, tags, err := runtimeConfig(document.Configs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	instance, err := core.StartInstance("json", configuration)
	if err != nil {
		fmt.Fprintln(os.Stderr, "start Xray:", err)
		os.Exit(1)
	}

	type job struct {
		row inputConfig
		tag string
	}
	jobs := make(chan job)
	results := make(chan result)
	var group sync.WaitGroup
	for index := 0; index < *workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for item := range jobs {
				results <- probe(instance, item.tag, item.row, document.Targets, document.TargetDials, *timeout)
			}
		}()
	}
	go func() {
		for index, row := range document.Configs {
			jobs <- job{row: row, tag: tags[index]}
		}
		close(jobs)
		group.Wait()
		close(results)
	}()

	output := make([]result, 0, len(document.Configs))
	for row := range results {
		output = append(output, row)
	}
	// Close before emitting the framed payload so asynchronous transport logs
	// cannot be appended after the machine-readable result.
	if err := instance.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "close Xray:", err)
	}
	sort.Slice(output, func(i, j int) bool {
		if output[i].PanelID != output[j].PanelID {
			return output[i].PanelID < output[j].PanelID
		}
		if output[i].SubscriptionIndex != output[j].SubscriptionIndex {
			return output[i].SubscriptionIndex < output[j].SubscriptionIndex
		}
		return strings.Compare(output[i].ConfigID, output[j].ConfigID) < 0
	})
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	fmt.Print("O3_RESULT_JSON=")
	if err := encoder.Encode(output); err != nil && !errors.Is(err, os.ErrClosed) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
