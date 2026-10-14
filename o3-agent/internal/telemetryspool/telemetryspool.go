package telemetryspool

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Provider returns one self-contained compact agent snapshot. The snapshot is
// captured before it is written to disk, so controller downtime cannot create
// a hole in host or cumulative meter telemetry.
type Provider func(context.Context) (map[string]any, error)

type Config struct {
	UploadURL     string `json:"upload_url"`
	IntervalSecs  int    `json:"interval_seconds"`
	MaxSpoolBytes int64  `json:"max_spool_bytes"`
}

type Status struct {
	Enabled          bool      `json:"enabled"`
	SpoolBatches     int       `json:"spool_batches"`
	SpoolBytes       int64     `json:"spool_bytes"`
	LastSequence     uint64    `json:"last_sequence"`
	LastUploadAt     time.Time `json:"last_upload_at,omitempty"`
	LastError        string    `json:"last_error,omitempty"`
	DroppedBatches   uint64    `json:"dropped_batches"`
	OldestAgeSeconds int64     `json:"oldest_batch_age_seconds"`
}

type batch struct {
	Version         int            `json:"version"`
	NodeID          string         `json:"node_id"`
	InstanceID      string         `json:"instance_id"`
	BootID          string         `json:"boot_id"`
	KernelBootID    string         `json:"kernel_boot_id,omitempty"`
	LeaseGeneration uint64         `json:"lease_generation,omitempty"`
	Sequence        uint64         `json:"sequence"`
	CapturedAt      int64          `json:"captured_at_ms"`
	Snapshot        map[string]any `json:"snapshot"`
}

type ack struct {
	AckSequence uint64 `json:"ack_sequence"`
}

type Collector struct {
	nodeID, instanceID, bootID, kernelBootID, token, stateDir string
	leaseGeneration                                           atomic.Uint64
	provider                                                  Provider
	client                                                    *http.Client
	mu                                                        sync.RWMutex
	config                                                    Config
	status                                                    Status
	done                                                      chan struct{}
	runOnce                                                   sync.Once
}

func New(nodeID, instanceID, bootID, token, stateDir string, provider Provider) *Collector {
	return NewWithKernelBootID(nodeID, instanceID, bootID, "", token, stateDir, provider)
}

func NewWithKernelBootID(nodeID, instanceID, bootID, kernelBootID, token, stateDir string, provider Provider) *Collector {
	c := &Collector{
		nodeID: nodeID, instanceID: instanceID, bootID: bootID, kernelBootID: kernelBootID, token: token,
		stateDir: stateDir, provider: provider,
		client: &http.Client{Timeout: 20 * time.Second}, done: make(chan struct{}),
		config: Config{IntervalSecs: 30, MaxSpoolBytes: 32 << 20},
	}
	c.loadConfig()
	c.loadSequence()
	return c
}

func (c *Collector) SetLeaseGeneration(generation uint64) { c.leaseGeneration.Store(generation) }

func normalize(config Config) Config {
	if config.IntervalSecs < 10 {
		config.IntervalSecs = 30
	}
	if config.IntervalSecs > 300 {
		config.IntervalSecs = 300
	}
	if config.MaxSpoolBytes < 4<<20 {
		config.MaxSpoolBytes = 4 << 20
	}
	if config.MaxSpoolBytes > 256<<20 {
		config.MaxSpoolBytes = 256 << 20
	}
	return config
}

func (c *Collector) UpdateConfig(config Config) {
	config = normalize(config)
	c.mu.Lock()
	changed := c.config != config
	c.config = config
	c.status.Enabled = config.UploadURL != ""
	c.mu.Unlock()
	if changed {
		data, _ := json.Marshal(config)
		if err := writeDurable(filepath.Join(c.stateDir, "telemetry-config.json"), data, 0600); err != nil {
			c.setError(err)
		}
	}
}

func (c *Collector) loadConfig() {
	data, err := os.ReadFile(filepath.Join(c.stateDir, "telemetry-config.json"))
	if err != nil {
		return
	}
	var config Config
	if json.Unmarshal(data, &config) == nil {
		c.config = normalize(config)
		c.status.Enabled = c.config.UploadURL != ""
	}
}

func (c *Collector) loadSequence() {
	data, err := os.ReadFile(filepath.Join(c.stateDir, "telemetry-sequence"))
	if err == nil {
		c.status.LastSequence, _ = strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	}
}

func (c *Collector) Snapshot() Status {
	c.refreshStatus()
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.status
}

func (c *Collector) Run(ctx context.Context) {
	c.runOnce.Do(func() { c.run(ctx) })
}

func (c *Collector) run(ctx context.Context) {
	defer close(c.done)
	spool := filepath.Join(c.stateDir, "telemetry-spool")
	if err := os.MkdirAll(spool, 0700); err != nil {
		c.setError(err)
		return
	}
	// Capture immediately after startup. This also guarantees at least one
	// cumulative meter checkpoint before a rapid agent upgrade.
	c.capture(ctx)
	capture := time.NewTicker(time.Second)
	upload := time.NewTicker(2 * time.Second)
	defer capture.Stop()
	defer upload.Stop()
	nextCapture := time.Now()
	for {
		select {
		case <-ctx.Done():
			// Best-effort final upload; the durable file remains if it fails.
			shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			c.capture(shutdown)
			c.uploadOldest(shutdown)
			cancel()
			return
		case now := <-capture.C:
			if !now.Before(nextCapture) {
				c.capture(ctx)
				c.mu.RLock()
				interval := time.Duration(c.config.IntervalSecs) * time.Second
				c.mu.RUnlock()
				nextCapture = now.Add(interval)
			}
		case <-upload.C:
			c.uploadOldest(ctx)
		}
	}
}

func (c *Collector) capture(ctx context.Context) {
	c.mu.RLock()
	enabled := c.config.UploadURL != ""
	c.mu.RUnlock()
	if !enabled || c.provider == nil {
		return
	}
	snapshot, err := c.provider(ctx)
	if err != nil {
		c.setError(fmt.Errorf("capture telemetry: %w", err))
		return
	}
	c.mu.Lock()
	c.status.LastSequence++
	sequence := c.status.LastSequence
	c.mu.Unlock()
	payload := batch{Version: 1, NodeID: c.nodeID, InstanceID: c.instanceID,
		BootID: c.bootID, KernelBootID: c.kernelBootID,
		LeaseGeneration: c.leaseGeneration.Load(), Sequence: sequence,
		CapturedAt: time.Now().UnixMilli(), Snapshot: snapshot}
	data, err := json.Marshal(payload)
	if err != nil {
		c.setError(err)
		return
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err = writer.Write(data); err == nil {
		err = writer.Close()
	}
	if err != nil {
		c.setError(err)
		return
	}
	name := filepath.Join(c.stateDir, "telemetry-spool", fmt.Sprintf("%020d.json.gz", sequence))
	if err := writeDurable(name, compressed.Bytes(), 0600); err != nil {
		c.setError(err)
		return
	}
	_ = writeDurable(filepath.Join(c.stateDir, "telemetry-sequence"), []byte(strconv.FormatUint(sequence, 10)+"\n"), 0600)
	c.enforceLimit()
}

func (c *Collector) uploadOldest(ctx context.Context) {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()
	if config.UploadURL == "" {
		return
	}
	files, _ := filepath.Glob(filepath.Join(c.stateDir, "telemetry-spool", "*.json.gz"))
	sort.Strings(files)
	if len(files) == 0 {
		c.refreshStatus()
		return
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		c.setError(err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, config.UploadURL, bytes.NewReader(data))
	if err != nil {
		c.setError(err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-O3-Node-ID", c.nodeID)
	req.Header.Set("X-O3-Instance-ID", c.instanceID)
	req.Header.Set("X-O3-Boot-ID", c.bootID)
	req.Header.Set("X-O3-Kernel-Boot-ID", c.kernelBootID)
	req.Header.Set("X-O3-Lease-Generation", strconv.FormatUint(c.leaseGeneration.Load(), 10))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	response, err := c.client.Do(req)
	if err != nil {
		c.setError(err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		c.setError(fmt.Errorf("telemetry upload HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body))))
		return
	}
	var accepted ack
	if json.NewDecoder(io.LimitReader(response.Body, 8<<10)).Decode(&accepted) != nil {
		c.setError(errors.New("telemetry upload returned invalid acknowledgement"))
		return
	}
	sequence, _ := strconv.ParseUint(strings.TrimSuffix(filepath.Base(files[0]), ".json.gz"), 10, 64)
	if accepted.AckSequence != sequence {
		c.setError(fmt.Errorf("telemetry acknowledgement mismatch: got %d want %d", accepted.AckSequence, sequence))
		return
	}
	if err := os.Remove(files[0]); err != nil && !errors.Is(err, os.ErrNotExist) {
		c.setError(err)
		return
	}
	c.mu.Lock()
	c.status.LastUploadAt = time.Now().UTC()
	c.status.LastError = ""
	c.mu.Unlock()
	c.refreshStatus()
}

func (c *Collector) enforceLimit() {
	c.mu.RLock()
	limit := c.config.MaxSpoolBytes
	c.mu.RUnlock()
	files, _ := filepath.Glob(filepath.Join(c.stateDir, "telemetry-spool", "*.json.gz"))
	sort.Strings(files)
	var total int64
	sizes := make(map[string]int64, len(files))
	for _, path := range files {
		if info, err := os.Stat(path); err == nil {
			sizes[path] = info.Size()
			total += info.Size()
		}
	}
	for len(files) > 1 && total > limit {
		path := files[0]
		files = files[1:]
		if os.Remove(path) == nil {
			total -= sizes[path]
			c.mu.Lock()
			c.status.DroppedBatches++
			c.mu.Unlock()
		}
	}
	c.refreshStatus()
}

func (c *Collector) refreshStatus() {
	files, _ := filepath.Glob(filepath.Join(c.stateDir, "telemetry-spool", "*.json.gz"))
	var total int64
	var oldest time.Time
	for _, path := range files {
		if info, err := os.Stat(path); err == nil {
			total += info.Size()
			if oldest.IsZero() || info.ModTime().Before(oldest) {
				oldest = info.ModTime()
			}
		}
	}
	c.mu.Lock()
	c.status.SpoolBatches = len(files)
	c.status.SpoolBytes = total
	if !oldest.IsZero() {
		c.status.OldestAgeSeconds = int64(time.Since(oldest).Seconds())
	} else {
		c.status.OldestAgeSeconds = 0
	}
	c.mu.Unlock()
}

func (c *Collector) setError(err error) {
	c.mu.Lock()
	if err == nil {
		c.status.LastError = ""
	} else {
		c.status.LastError = err.Error()
	}
	c.mu.Unlock()
}

func (c *Collector) Wait(timeout time.Duration) bool {
	select {
	case <-c.done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func writeDurable(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary := path + ".tmp"
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if err = os.Rename(temporary, path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err == nil {
		err = directory.Sync()
		_ = directory.Close()
	}
	return err
}
