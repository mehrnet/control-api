package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// collectAlcatelModemStatus reads the small public GetSystemStatus document.
// It is deliberately best-effort: modem telemetry must never hold up a probe
// report or turn a healthy customer-path cycle into a failed one.
func collectAlcatelModemStatus(baseURL, requestKey string) map[string]any {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil
	}
	started := time.Now()
	result := map[string]any{
		"kind": "alcatel-jrd", "available": false,
		"collected_at_ms": time.Now().UnixMilli(),
	}
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "method": "GetSystemStatus", "id": "o3", "params": map[string]any{},
	})
	request, err := http.NewRequest(http.MethodPost, baseURL+"/jrd/webapi", bytes.NewReader(body))
	if err != nil {
		result["error"] = err.Error()
		return result
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Referer", baseURL+"/index.html")
	if strings.TrimSpace(requestKey) != "" {
		request.Header.Set("_TclRequestVerificationKey", strings.TrimSpace(requestKey))
	}
	client := directHTTPClient(2500 * time.Millisecond)
	response, err := client.Do(request)
	result["latency_ms"] = roundedMS(time.Since(started))
	if err != nil {
		result["error"] = truncateError(err, 160)
		return result
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil || response.StatusCode < 200 || response.StatusCode >= 300 {
		result["error"] = fmt.Sprintf("HTTP %d", response.StatusCode)
		return result
	}
	var document struct {
		Result map[string]any `json:"result"`
		Error  any            `json:"error"`
	}
	if json.Unmarshal(payload, &document) != nil || document.Result == nil {
		result["error"] = "modem returned an invalid status document"
		return result
	}
	result["available"] = true
	delete(result, "error")
	fields := map[string]string{
		"bat_cap": "battery_percent", "bat_level": "battery_level",
		"chg_state": "charging_state", "NetworkType": "network_type",
		"NetworkName": "operator", "SignalStrength": "signal_strength",
		"ConnectionStatus": "connection_status", "Roaming": "roaming",
		"curr_num": "connected_devices",
	}
	for source, destination := range fields {
		if value, found := document.Result[source]; found {
			result[destination] = value
		}
	}
	return result
}
