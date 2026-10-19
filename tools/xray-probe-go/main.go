package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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

var probeVersion = "development"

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
	NativeDelayMS     float64   `json:"native_delay_ms,omitempty"`
	NativeSamplesMS   []float64 `json:"native_samples_ms,omitempty"`
	WarmMinTTFBMS     float64   `json:"warm_min_ttfb_ms,omitempty"`
	WarmSamplesMS     []float64 `json:"warm_samples_ms,omitempty"`
	ReusedSamples     int       `json:"reused_samples,omitempty"`
	LatencySemantics  string    `json:"latency_semantics,omitempty"`
	Error             string    `json:"error,omitempty"`
	FailureScope      string    `json:"failure_scope,omitempty"`
	TargetAttempts    []attempt `json:"target_attempts,omitempty"`
}

func roundedMS(duration time.Duration) float64 {
	return float64(duration.Microseconds()) / 1000
}

func minimum(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	value := values[0]
	for _, candidate := range values[1:] {
		if candidate < value {
			value = candidate
		}
	}
	return value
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
		stream, _ := value["streamSettings"].(map[string]any)
		if stream == nil {
			stream = map[string]any{}
		}
		sockopt, _ := stream["sockopt"].(map[string]any)
		if sockopt == nil {
			sockopt = map[string]any{}
		}
		// Subscription endpoints are evaluated from an Iranian IPv4 vantage.
		// Preserve every existing socket option while ensuring Xray never treats
		// a reachable AAAA endpoint as evidence that the customer path is healthy.
		sockopt["domainStrategy"] = "UseIPv4"
		stream["sockopt"] = sockopt
		value["streamSettings"] = stream
		outbounds = append(outbounds, value)
		tags = append(tags, tag)
	}
	payload, err := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": outbounds,
	})
	return payload, tags, err
}

type delayMeasurement struct {
	coldTTFBMS      float64
	nativeDelayMS   float64
	nativeSamplesMS []float64
	warmMinTTFBMS   float64
	warmSamplesMS   []float64
	reusedSamples   int
}

func measureTarget(instance *core.Instance, outboundTag, target string, timeout time.Duration) (delayMeasurement, error) {
	parsedTarget, err := url.Parse(target)
	if err != nil || parsedTarget.Hostname() == "" {
		return delayMeasurement{}, fmt.Errorf("invalid target URL %q", target)
	}
	transport := &http.Transport{
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   false,
		DialContext: func(ctx context.Context, network, address string) (xnet.Conn, error) {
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
	type requestMeasurement struct {
		ttfbMS, totalMS float64
		reused          bool
	}
	request := func() (requestMeasurement, error) {
		reused := false
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		ctx := httptrace.WithClientTrace(context.Background(), trace)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return requestMeasurement{}, err
		}
		started := time.Now()
		response, err := client.Do(req)
		ttfb := roundedMS(time.Since(started))
		if err != nil {
			return requestMeasurement{}, err
		}
		_, readErr := io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNoContent {
			return requestMeasurement{}, fmt.Errorf("invalid status: %s", response.Status)
		}
		if readErr != nil {
			return requestMeasurement{}, fmt.Errorf("failed to read response body: %w", readErr)
		}
		// AndroidLibXrayLite returns time.Duration.Milliseconds(), so retain
		// its integer-millisecond precision for the native-compatible metric.
		total := float64(time.Since(started).Milliseconds())
		return requestMeasurement{ttfbMS: ttfb, totalMS: total, reused: reused}, nil
	}

	// v2rayNG's native MeasureOutboundDelay performs exactly two requests and
	// returns the lower complete-response duration. It does not require the
	// second request to reuse the first connection.
	requests := make([]requestMeasurement, 0, 4)
	var lastErr error
	for index := 0; index < 2; index++ {
		value, requestErr := request()
		if requestErr != nil {
			lastErr = requestErr
			requests = append(requests, requestMeasurement{})
			continue
		}
		requests = append(requests, value)
	}
	nativeSamples := make([]float64, 0, 2)
	for _, value := range requests {
		if value.totalMS > 0 {
			nativeSamples = append(nativeSamples, value.totalMS)
		}
	}
	if len(nativeSamples) == 0 {
		return delayMeasurement{}, lastErr
	}
	measurement := delayMeasurement{
		nativeDelayMS: minimum(nativeSamples), nativeSamplesMS: nativeSamples,
	}
	if requests[0].ttfbMS > 0 {
		measurement.coldTTFBMS = requests[0].ttfbMS
	}

	// Preserve the previous O3 metric independently: request one warms the
	// transport, then requests two through four provide three reused TTFBs.
	for len(requests) < 4 {
		time.Sleep(75 * time.Millisecond)
		value, requestErr := request()
		if requestErr != nil {
			requests = append(requests, requestMeasurement{})
			continue
		}
		requests = append(requests, value)
	}
	warmValid := len(requests) == 4
	for _, value := range requests[1:4] {
		if value.ttfbMS <= 0 || !value.reused {
			warmValid = false
			break
		}
		measurement.reusedSamples++
		measurement.warmSamplesMS = append(measurement.warmSamplesMS, value.ttfbMS)
	}
	if warmValid {
		measurement.warmMinTTFBMS = minimum(measurement.warmSamplesMS)
	}
	return measurement, nil
}

func probe(instance *core.Instance, outboundTag string, row inputConfig, targets []string, timeout time.Duration) result {
	answer := result{
		PanelID: row.PanelID, ConfigID: row.ConfigID, ConnectionID: row.ConnectionID,
		Remark: row.Remark, Protocol: row.Protocol, Transport: row.Transport,
		Security: row.Security, EndpointHost: row.EndpointHost, EndpointPort: row.EndpointPort,
		SubscriptionIndex: row.SubscriptionIndex, Status: "failed",
	}
	// Exercise every control through the same embedded Xray runtime. Different
	// HTTPS origins cannot share a TCP/TLS connection, but they do share the
	// exact same tunnel lifecycle and Xray state. A target-specific outage must
	// not make a healthy tunnel look unavailable.
	type measuredTarget struct {
		target string
		value  delayMeasurement
		err    error
	}
	measurements := make(chan measuredTarget, len(targets))
	for _, target := range targets {
		target := target
		go func() {
			value, err := measureTarget(instance, outboundTag, target, timeout)
			measurements <- measuredTarget{target: target, value: value, err: err}
		}()
	}
	for range targets {
		measured := <-measurements
		entry := attempt{TargetURL: measured.target, SamplesMS: measured.value.nativeSamplesMS}
		if measured.err != nil {
			entry.Error = measured.err.Error()
			answer.TargetAttempts = append(answer.TargetAttempts, entry)
			continue
		}
		answer.TargetAttempts = append(answer.TargetAttempts, entry)
		if answer.Status == "ok" && answer.NativeDelayMS <= measured.value.nativeDelayMS {
			continue
		}
		answer.Status = "ok"
		answer.TargetURL = measured.target
		answer.ColdTTFBMS = measured.value.coldTTFBMS
		answer.NativeDelayMS = measured.value.nativeDelayMS
		answer.NativeSamplesMS = measured.value.nativeSamplesMS
		answer.WarmMinTTFBMS = measured.value.warmMinTTFBMS
		answer.WarmSamplesMS = measured.value.warmSamplesMS
		answer.WarmTTFBMS = measured.value.nativeDelayMS
		answer.ReusedSamples = measured.value.reusedSamples
	}
	if answer.Status == "ok" {
		answer.LatencySemantics = "minimum_v2rayng_delay_across_connectivity_targets"
		if len(answer.TargetAttempts) > 1 {
			for _, entry := range answer.TargetAttempts {
				if entry.Error != "" {
					answer.FailureScope = "target_specific_partial"
					break
				}
			}
		}
		return answer
	}
	answer.FailureScope = "tunnel_or_all_targets_failed"
	if len(answer.TargetAttempts) > 0 {
		answer.Error = answer.TargetAttempts[len(answer.TargetAttempts)-1].Error
	} else {
		answer.Error = "no targets configured"
	}
	return answer
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(probeVersion)
		return
	}
	// Embedded Xray otherwise emits protocol deprecation warnings directly to
	// stdout before our structured reporter result. Keep genuine errors while
	// preserving one clean JSON line per systemd invocation.
	clog.ReplaceWithSeverityLogger(clog.Severity_Error)
	if len(os.Args) > 1 && os.Args[1] == "probe-one" {
		if err := runProbeOne(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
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
				results <- probe(instance, item.tag, item.row, document.Targets, *timeout)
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

// runProbeOne is intentionally a process boundary around one embedded Xray
// runtime. Some transports can block inside Xray startup or shutdown despite
// every HTTP request having a deadline. The reporter invokes this command with
// an OS-level context deadline, so a defective configuration cannot stall the
// complete monitoring cycle or retain a wedged Xray runtime in the reporter.
func runProbeOne(arguments []string) error {
	flags := flag.NewFlagSet("probe-one", flag.ContinueOnError)
	targetsValue := flags.String("targets", strings.Join(defaultConnectivityTargets(), ","), "comma-separated delay-test URLs")
	legacyTarget := flags.String("target", "", "legacy single delay-test URL")
	timeout := flags.Duration("timeout", 6*time.Second, "timeout per HTTPS request")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	payload, err := io.ReadAll(io.LimitReader(os.Stdin, 2<<20))
	if err != nil {
		return fmt.Errorf("read probe input: %w", err)
	}
	var row inputConfig
	if err := json.Unmarshal(payload, &row); err != nil {
		return fmt.Errorf("decode probe input: %w", err)
	}
	configuration, tags, err := runtimeConfig([]inputConfig{row})
	if err != nil {
		return err
	}
	instance, err := core.StartInstance("json", configuration)
	if err != nil {
		return fmt.Errorf("start Xray: %w", err)
	}
	targets := splitTargets(*targetsValue)
	if strings.TrimSpace(*legacyTarget) != "" {
		targets = []string{strings.TrimSpace(*legacyTarget)}
	}
	value := probe(instance, tags[0], row, targets, *timeout)
	// The process itself is the lifecycle boundary. Do not call Instance.Close:
	// some transports can block there after a perfectly valid measurement and
	// make the parent discard a successful result at its hard deadline. Process
	// exit releases the isolated runtime without affecting the reporter.
	if err := json.NewEncoder(os.Stdout).Encode(value); err != nil {
		return err
	}
	return nil
}
