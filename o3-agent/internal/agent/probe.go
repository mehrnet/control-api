package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

const (
	maxProbeTargets     = 64
	maxProbeSamples     = 20
	maxProbeParallelism = 32
)

type probeTarget struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Port    uint16 `json:"port"`
}

type probeRequest struct {
	JobID       string        `json:"job_id"`
	Samples     int           `json:"samples"`
	TimeoutMS   int           `json:"timeout_ms"`
	Parallelism int           `json:"parallelism"`
	Targets     []probeTarget `json:"targets"`
}

type probeResult struct {
	ID        string  `json:"id"`
	Address   string  `json:"address"`
	Port      uint16  `json:"port"`
	Sent      int     `json:"sent"`
	Received  int     `json:"received"`
	LossPct   float64 `json:"loss_pct"`
	MinMS     float64 `json:"min_ms,omitempty"`
	AverageMS float64 `json:"average_ms,omitempty"`
	MedianMS  float64 `json:"median_ms,omitempty"`
	P95MS     float64 `json:"p95_ms,omitempty"`
	MaxMS     float64 `json:"max_ms,omitempty"`
	Error     string  `json:"error,omitempty"`
}

type probeResponse struct {
	JobID      string        `json:"job_id"`
	SourceNode string        `json:"source_node"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at"`
	Results    []probeResult `json:"results"`
}

func decodeProbeRequest(r *http.Request) (probeRequest, error) {
	var value probeRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&value); err != nil {
		return value, err
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return value, errors.New("request must contain one JSON object")
	}
	if value.JobID == "" {
		return value, errors.New("job_id is required")
	}
	if len(value.Targets) == 0 || len(value.Targets) > maxProbeTargets {
		return value, fmt.Errorf("targets must contain 1-%d entries", maxProbeTargets)
	}
	if value.Samples == 0 {
		value.Samples = 5
	}
	if value.Samples < 1 || value.Samples > maxProbeSamples {
		return value, fmt.Errorf("samples must be between 1 and %d", maxProbeSamples)
	}
	if value.TimeoutMS == 0 {
		value.TimeoutMS = 1500
	}
	if value.TimeoutMS < 100 || value.TimeoutMS > 5000 {
		return value, errors.New("timeout_ms must be between 100 and 5000")
	}
	if value.Parallelism == 0 {
		value.Parallelism = 12
	}
	if value.Parallelism < 1 || value.Parallelism > maxProbeParallelism {
		return value, fmt.Errorf("parallelism must be between 1 and %d", maxProbeParallelism)
	}
	seen := make(map[string]bool, len(value.Targets))
	for i, target := range value.Targets {
		if target.ID == "" || target.Address == "" || target.Port == 0 {
			return value, fmt.Errorf("target %d requires id, address, and port", i)
		}
		if seen[target.ID] {
			return value, fmt.Errorf("duplicate target id %q", target.ID)
		}
		seen[target.ID] = true
	}
	return value, nil
}

func percentile(sorted []float64, fraction float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	index := int(float64(len(sorted)-1)*fraction + 0.5)
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

func probeOne(target probeTarget, samples int, timeout time.Duration) probeResult {
	result := probeResult{ID: target.ID, Address: target.Address, Port: target.Port, Sent: samples}
	latencies := make([]float64, 0, samples)
	endpoint := net.JoinHostPort(target.Address, fmt.Sprint(target.Port))
	var lastError string
	for range samples {
		started := time.Now()
		connection, err := net.DialTimeout("tcp", endpoint, timeout)
		if err != nil {
			lastError = err.Error()
			continue
		}
		_ = connection.Close()
		latencies = append(latencies, float64(time.Since(started).Microseconds())/1000)
	}
	result.Received = len(latencies)
	result.LossPct = float64(samples-len(latencies)) * 100 / float64(samples)
	if len(latencies) == 0 {
		result.Error = lastError
		return result
	}
	sort.Float64s(latencies)
	var total float64
	for _, latency := range latencies {
		total += latency
	}
	result.MinMS = latencies[0]
	result.AverageMS = total / float64(len(latencies))
	result.MedianMS = percentile(latencies, 0.5)
	result.P95MS = percentile(latencies, 0.95)
	result.MaxMS = latencies[len(latencies)-1]
	if lastError != "" {
		result.Error = lastError
	}
	return result
}

func (s *Service) probes(w http.ResponseWriter, r *http.Request) {
	request, err := decodeProbeRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	started := time.Now().UTC()
	results := make([]probeResult, len(request.Targets))
	jobs := make(chan int)
	workers := request.Parallelism
	if workers > len(request.Targets) {
		workers = len(request.Targets)
	}
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				results[index] = probeOne(
					request.Targets[index], request.Samples,
					time.Duration(request.TimeoutMS)*time.Millisecond,
				)
			}
		}()
	}
	for index := range request.Targets {
		jobs <- index
	}
	close(jobs)
	group.Wait()
	writeJSON(w, http.StatusOK, probeResponse{
		JobID: request.JobID, SourceNode: s.cfg.NodeID, StartedAt: started,
		FinishedAt: time.Now().UTC(), Results: results,
	})
}
