package accesslog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type Config struct {
	RawRecords           bool   `json:"raw_records"`
	Enabled              bool   `json:"enabled"`
	RetentionHours       int    `json:"retention_hours"`
	MaxSpoolBytes        int64  `json:"max_spool_bytes"`
	BatchEvents          int    `json:"batch_events"`
	FlushIntervalSeconds int    `json:"flush_interval_seconds"`
	UploadURL            string `json:"upload_url"`
}

type Source struct {
	ID            string // Optional independent cursor for multiple raw sources of one container.
	ContainerName string
	PanelID       string
	Path          string
}

type Event struct {
	RawDocker            string `json:"raw_docker,omitempty"`
	Sequence             uint64 `json:"sequence"`
	ObservedAtMS         int64  `json:"observed_at_ms"`
	PanelID              string `json:"panel_id"`
	ContainerName        string `json:"container_name"`
	UserKey              string `json:"user_key"`
	InboundTag           string `json:"inbound_tag"`
	SourceIP             string `json:"source_ip"`
	SourcePort           uint16 `json:"source_port,omitempty"`
	PublicPort           uint16 `json:"public_port,omitempty"`
	TranslatedSourcePort uint16 `json:"translated_source_port,omitempty"`
	Destination          string `json:"destination"`
	DestinationPort      uint16 `json:"destination_port"`
	Network              string `json:"network"`
	Outcome              string `json:"outcome"`
	Count                uint64 `json:"count,omitempty"`
}

type EdgeSample struct {
	Event
	Cumulative uint64
	PublicPort uint16
}

type EdgeProvider func(context.Context) ([]EdgeSample, error)

type batch struct {
	Version         int               `json:"version"`
	NodeID          string            `json:"node_id"`
	InstanceID      string            `json:"instance_id"`
	BootID          string            `json:"boot_id"`
	KernelBootID    string            `json:"kernel_boot_id,omitempty"`
	LeaseGeneration uint64            `json:"lease_generation,omitempty"`
	FirstSequence   uint64            `json:"first_sequence"`
	LastSequence    uint64            `json:"last_sequence"`
	Events          []Event           `json:"events"`
	Cursors         map[string]cursor `json:"cursors,omitempty"`
}

type dockerLine struct {
	Log  string `json:"log"`
	Time string `json:"time"`
}

type cursor struct {
	Path   string `json:"path"`
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

type tail struct {
	source Source
	cursor cursor
}

type Status struct {
	IndependentSources    []string  `json:"independent_sources,omitempty"`
	Enabled               bool      `json:"enabled"`
	Sources               int       `json:"sources"`
	PendingEvents         int       `json:"pending_events"`
	SpoolBytes            int64     `json:"spool_bytes"`
	SpoolBatches          int       `json:"spool_batches"`
	ConfiguredSpoolBytes  int64     `json:"configured_spool_bytes"`
	EffectiveSpoolBytes   int64     `json:"effective_spool_bytes"`
	SpoolUsagePercent     float64   `json:"spool_usage_percent"`
	PressureLevel         string    `json:"pressure_level"`
	OldestBatchAgeSeconds int64     `json:"oldest_batch_age_seconds"`
	LastUploadAgeSeconds  int64     `json:"last_upload_age_seconds"`
	LastSequence          uint64    `json:"last_sequence"`
	LastUploadAt          time.Time `json:"last_upload_at,omitempty"`
	LastError             string    `json:"last_error,omitempty"`
	DroppedBatches        uint64    `json:"dropped_batches"`
	DroppedEvents         uint64    `json:"dropped_events"`
	LastDropAt            time.Time `json:"last_drop_at,omitempty"`
	CorruptBatches        uint64    `json:"corrupt_batches"`
	QuarantineBytes       int64     `json:"quarantine_bytes"`
	OldestBatchAt         time.Time `json:"oldest_batch_at,omitempty"`
}

type SourceProvider func(context.Context) ([]Source, error)

type Collector struct {
	nodeID, instanceID, bootID, kernelBootID, token, stateDir string
	leaseGeneration                                           atomic.Uint64
	provider                                                  SourceProvider
	client                                                    *http.Client
	mu                                                        sync.RWMutex
	config                                                    Config
	status                                                    Status
	sequence                                                  uint64
	cursors                                                   map[string]cursor
	tails                                                     map[string]*tail
	pending                                                   []Event
	edgeProvider                                              EdgeProvider
	edgeCounters                                              map[string]uint64
	done                                                      chan struct{}
	runOnce                                                   sync.Once
	spoolLimit                                                func(string, int64, int64) int64
}

type uploadAck struct {
	Status      string `json:"status"`
	AckSequence uint64 `json:"ack_sequence"`
}

var accessPattern = regexp.MustCompile(`\bfrom\s+(\S+)\s+(accepted|rejected)\s+(tcp|udp):([^\s]+)(?:\s+\[([^\]]+)\])?`)
var emailPattern = regexp.MustCompile(`\bemail:\s*([^\s]+)`)
var routeSeparator = regexp.MustCompile(`\s+(?:>>|->)\s+`)

func Parse(line string, observedAt time.Time, source Source) (Event, bool) {
	match := accessPattern.FindStringSubmatch(strings.TrimSpace(line))
	if len(match) == 0 {
		return Event{}, false
	}
	sourceIP, sourcePort := splitEndpoint(match[1])
	destination, destinationPort := splitEndpoint(match[4])
	if sourceIP == "" || destination == "" {
		return Event{}, false
	}
	user := ""
	if value := emailPattern.FindStringSubmatch(line); len(value) > 1 {
		user = strings.TrimSpace(value[1])
	}
	inbound := ""
	if len(match) > 5 {
		parts := routeSeparator.Split(match[5], 2)
		if len(parts) > 0 {
			inbound = strings.TrimSpace(parts[0])
		}
	}
	return Event{
		ObservedAtMS: observedAt.UnixMilli(), PanelID: source.PanelID,
		ContainerName: source.ContainerName, UserKey: user, InboundTag: inbound,
		SourceIP: sourceIP, SourcePort: sourcePort, Destination: destination,
		DestinationPort: destinationPort, Network: strings.ToLower(match[3]),
		Outcome: strings.ToLower(match[2]),
	}, true
}

func splitEndpoint(value string) (string, uint16) {
	value = strings.TrimSpace(value)
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		index := strings.LastIndex(value, ":")
		if index < 1 {
			return strings.Trim(value, "[]"), 0
		}
		host, port = strings.Trim(value[:index], "[]"), value[index+1:]
	}
	number, _ := strconv.ParseUint(port, 10, 16)
	return strings.ToLower(strings.Trim(host, "[]")), uint16(number)
}

func New(nodeID, instanceID, bootID, token, stateDir string, provider SourceProvider) *Collector {
	return NewWithKernelBootID(nodeID, instanceID, bootID, "", token, stateDir, provider)
}

func NewWithKernelBootID(nodeID, instanceID, bootID, kernelBootID, token, stateDir string, provider SourceProvider) *Collector {
	collector := &Collector{
		nodeID: nodeID, instanceID: instanceID, bootID: bootID, kernelBootID: kernelBootID, token: token,
		stateDir: stateDir, provider: provider, client: &http.Client{Timeout: 15 * time.Second},
		config: Config{
			RetentionHours: 24, MaxSpoolBytes: 128 << 20, BatchEvents: 1000,
			FlushIntervalSeconds: 5,
		},
		cursors: map[string]cursor{}, tails: map[string]*tail{}, edgeCounters: map[string]uint64{},
		done:       make(chan struct{}),
		spoolLimit: filesystemSpoolLimit,
	}
	collector.loadState()
	collector.loadConfig()
	return collector
}

func (c *Collector) SetLeaseGeneration(generation uint64) { c.leaseGeneration.Store(generation) }

func (c *Collector) SetEdgeProvider(provider EdgeProvider) { c.edgeProvider = provider }

func (c *Collector) UpdateConfig(config Config) {
	config = normalizeConfig(config)
	c.mu.Lock()
	changed := c.config != config
	c.config = config
	c.status.Enabled = config.Enabled
	c.mu.Unlock()
	if changed {
		data, err := json.Marshal(config)
		if err == nil {
			err = writeFileDurable(filepath.Join(c.stateDir, "access-config.json"), data, 0600)
		}
		if err != nil {
			c.setError(fmt.Errorf("persist access-log config: %w", err))
		}
	}
}

func normalizeConfig(config Config) Config {
	if config.RetentionHours < 1 {
		config.RetentionHours = 24
	}
	if config.MaxSpoolBytes < 16<<20 {
		config.MaxSpoolBytes = 16 << 20
	}
	if config.BatchEvents < 50 {
		config.BatchEvents = 50
	}
	if config.BatchEvents > 2000 {
		config.BatchEvents = 2000
	}
	if config.FlushIntervalSeconds < 1 {
		config.FlushIntervalSeconds = 5
	}
	if config.FlushIntervalSeconds > 30 {
		config.FlushIntervalSeconds = 30
	}
	return config
}

func (c *Collector) loadConfig() {
	data, err := os.ReadFile(filepath.Join(c.stateDir, "access-config.json"))
	if err != nil {
		return
	}
	var config Config
	if json.Unmarshal(data, &config) != nil {
		return
	}
	config = normalizeConfig(config)
	c.config = config
	c.status.Enabled = config.Enabled
}

func (c *Collector) Snapshot() Status {
	c.updateSpoolStatus(filepath.Join(c.stateDir, "access-spool"))
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.status
}

func (c *Collector) Run(ctx context.Context) {
	c.runOnce.Do(func() { c.run(ctx) })
}

func (c *Collector) run(ctx context.Context) {
	defer close(c.done)
	spool := filepath.Join(c.stateDir, "access-spool")
	if err := os.MkdirAll(spool, 0700); err != nil {
		c.setError(err)
		return
	}
	discover := time.NewTicker(10 * time.Second)
	poll := time.NewTicker(250 * time.Millisecond)
	flush := time.NewTicker(time.Second)
	// Sealing every second creates one controller request and transaction per
	// active node even when only a handful of events arrived. Evaluate once per
	// second, seal on the configured cadence, and still seal immediately when a
	// batch fills. Keep two upload slots per second so recovery drains quickly.
	upload := time.NewTicker(500 * time.Millisecond)
	edge := time.NewTicker(15 * time.Second)
	defer discover.Stop()
	defer poll.Stop()
	defer flush.Stop()
	defer upload.Stop()
	defer edge.Stop()
	c.refreshSources(ctx)
	// Close the restart window on both sides: consume access lines and sample
	// the still-persisted nftables/conntrack state immediately on startup.
	c.readSources()
	c.readEdge(ctx)
	lastFlush := time.Now()
	for {
		select {
		case <-ctx.Done():
			// Docker keeps writing while the agent is upgraded. Seal everything that
			// is readable now and take one final edge snapshot before exiting.
			c.readSources()
			finalCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			c.readEdge(finalCtx)
			cancel()
			c.flush(spool)
			return
		case <-discover.C:
			c.refreshSources(ctx)
		case <-poll.C:
			c.readSources()
			if c.batchFull() {
				c.flush(spool)
				lastFlush = time.Now()
			}
		case <-flush.C:
			if c.isEnabled() {
				if c.flushDue(lastFlush, time.Now()) {
					c.flush(spool)
					lastFlush = time.Now()
				}
			} else {
				c.discardDisabled(spool)
			}
			c.enforceSpool(spool)
		case <-upload.C:
			c.uploadBurst(ctx, spool)
		case <-edge.C:
			c.readEdge(ctx)
		}
	}
}

func (c *Collector) batchFull() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.pending) >= c.config.BatchEvents
}

func (c *Collector) flushDue(lastFlush, now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.pending) == 0 {
		return false
	}
	return now.Sub(lastFlush) >= time.Duration(c.config.FlushIntervalSeconds)*time.Second
}

// Wait blocks until Run has sealed its final batch and durably persisted its
// source/NAT cursors. It lets service upgrades stop without leaving the final
// in-memory access events behind. A hard kill can still only cause replay: the
// source cursor is advanced on disk after the batch itself is durable.
func (c *Collector) Wait(timeout time.Duration) bool {
	if timeout <= 0 {
		<-c.done
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-c.done:
		return true
	case <-timer.C:
		return false
	}
}

func (c *Collector) readEdge(ctx context.Context) {
	if !c.isEnabled() || c.edgeProvider == nil || c.rawSpoolFull() {
		return
	}
	samples, err := c.edgeProvider(ctx)
	if err != nil {
		c.setError(err)
		return
	}
	// Exact sampled NAT tuples are short-lived and unlock hop correlation, so
	// queue them before the longer-lived aggregate pre-auth counters.  A busy
	// edge can otherwise fill every bounded batch with high cumulative attempt
	// counters and indefinitely starve NAT mappings.
	sort.Slice(samples, func(i, j int) bool {
		leftNAT := samples[i].Event.Outcome == "nat_mapping"
		rightNAT := samples[j].Event.Outcome == "nat_mapping"
		if leftNAT != rightNAT {
			return leftNAT
		}
		return samples[i].Cumulative > samples[j].Cumulative
	})
	c.mu.RLock()
	available := c.config.BatchEvents - len(c.pending)
	c.mu.RUnlock()
	if available <= 0 {
		return
	}
	seen := make(map[string]bool, len(samples))
	for _, sample := range samples {
		key := edgeKey(sample)
		seen[key] = true
		previous := c.edgeCounters[key]
		delta := sample.Cumulative
		if sample.Cumulative >= previous {
			delta = sample.Cumulative - previous
		}
		if delta == 0 {
			c.edgeCounters[key] = sample.Cumulative
			continue
		}
		if available <= 0 {
			continue
		}
		c.sequence++
		sample.Sequence = c.sequence
		sample.Count = delta
		c.pending = append(c.pending, sample.Event)
		c.edgeCounters[key] = sample.Cumulative
		available--
	}
	for key := range c.edgeCounters {
		if !seen[key] {
			delete(c.edgeCounters, key)
		}
	}
	c.mu.Lock()
	c.status.PendingEvents = len(c.pending)
	c.status.LastSequence = c.sequence
	c.mu.Unlock()
}

func edgeKey(sample EdgeSample) string {
	event := sample.Event
	return event.Outcome + "\x00" + event.Network + "\x00" + event.SourceIP + "\x00" + strconv.Itoa(int(event.SourcePort)) + "\x00" + strconv.Itoa(int(sample.PublicPort)) + "\x00" + strconv.Itoa(int(event.TranslatedSourcePort)) + "\x00" + event.PanelID + "\x00" + event.InboundTag
}

func (c *Collector) isEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.config.Enabled
}

func (c *Collector) refreshSources(ctx context.Context) {
	c.mu.RLock()
	enabled := c.config.Enabled
	raw := c.config.RawRecords
	c.mu.RUnlock()
	if !enabled {
		return
	}
	sources, err := c.provider(ctx)
	if err != nil {
		c.setError(err)
		return
	}
	seen := map[string]bool{}
	independent := []string{}
	for _, source := range sources {
		if source.Path == "" {
			continue
		}
		if source.ID != "" {
			file, openErr := openRawSource(source.Path, true)
			if openErr != nil {
				c.setError(openErr)
				continue
			}
			file.Close()
		}
		key := source.ID
		if key == "" {
			key = source.ContainerName
		}
		seen[key] = true
		if source.ID != "" {
			independent = append(independent, source.ID)
		}
		if existing := c.tails[key]; existing != nil && existing.source.Path == source.Path {
			existing.source = source
			continue
		}
		value := c.cursors[key]
		samePath := value.Path == source.Path
		value.Path = source.Path
		if info, err := os.Stat(source.Path); err == nil {
			inode := fileInode(info)
			if value.Inode != inode && !(raw && samePath && hasRetainedSource(source.Path, value)) {
				value.Inode, value.Offset = inode, info.Size()
				if raw {
					value.Offset = 0
				}
			}
		}
		c.tails[key] = &tail{source: source, cursor: value}
	}
	for name := range c.tails {
		if !seen[name] {
			delete(c.tails, name)
		}
	}
	sort.Strings(independent)
	c.mu.Lock()
	c.status.IndependentSources = independent
	c.status.Sources = len(c.tails)
	c.mu.Unlock()
}

func (c *Collector) rawSpoolFull() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.config.RawRecords && c.status.SpoolBytes >= c.config.MaxSpoolBytes
}

func (c *Collector) readSources() {
	c.mu.RLock()
	enabled := c.config.Enabled
	batchSize := c.config.BatchEvents
	rawRecords := c.config.RawRecords
	c.mu.RUnlock()
	if !enabled || c.rawSpoolFull() {
		return
	}
	rawBytes := 0
	for _, event := range c.pending {
		rawBytes += len(event.RawDocker)
	}
	for name, item := range c.tails {
		info, err := os.Stat(item.source.Path)
		if err != nil {
			continue
		}
		inode := fileInode(info)
		readPath := item.source.Path
		drainingPrevious := false
		if item.cursor.Inode != inode || info.Size() < item.cursor.Offset {
			if item.cursor.Inode != inode && hasRetainedSource(item.source.Path, item.cursor) {
				readPath = item.source.Path + ".1"
				drainingPrevious = true
			} else {
				item.cursor = cursor{Path: item.source.Path, Inode: inode}
			}
		}
		file, err := openRawSource(readPath, item.source.ID != "")
		if err != nil {
			continue
		}
		openedInfo, statErr := file.Stat()
		wantedInode := inode
		if drainingPrevious {
			wantedInode = item.cursor.Inode
		}
		if statErr != nil || fileInode(openedInfo) != wantedInode {
			file.Close()
			continue
		}
		_, err = file.Seek(item.cursor.Offset, io.SeekStart)
		if err != nil {
			file.Close()
			continue
		}
		reader := bufio.NewReaderSize(file, 64*1024)
		var lastReadErr error
		for len(c.pending) < batchSize && (!rawRecords || rawBytes < 1<<20) {
			line, readErr := reader.ReadBytes('\n')
			lastReadErr = readErr
			if len(line) > 0 && readErr == nil {
				item.cursor.Offset += int64(len(line))
				if rawRecords {
					rawBytes += len(line)
					c.sequence++
					c.pending = append(c.pending, Event{Sequence: c.sequence,
						ObservedAtMS: time.Now().UnixMilli(), PanelID: item.source.PanelID,
						ContainerName: item.source.ContainerName, RawDocker: string(line)})
					continue
				}
				var wrapped dockerLine
				if json.Unmarshal(line, &wrapped) == nil {
					observed := time.Now().UTC()
					if parsed, parseErr := time.Parse(time.RFC3339Nano, wrapped.Time); parseErr == nil {
						observed = parsed
					}
					if event, ok := Parse(wrapped.Log, observed, item.source); ok {
						c.sequence++
						event.Sequence = c.sequence
						c.pending = append(c.pending, event)
					}
				}
			}
			if readErr != nil {
				break
			}
		}
		file.Close()
		if drainingPrevious && lastReadErr == io.EOF {
			item.cursor = cursor{Path: item.source.Path, Inode: inode}
		}
		c.cursors[name] = item.cursor
		if len(c.pending) >= batchSize || (rawRecords && rawBytes >= 1<<20) {
			break
		}
	}
	c.mu.Lock()
	c.status.PendingEvents = len(c.pending)
	c.status.LastSequence = c.sequence
	c.mu.Unlock()
}

func (c *Collector) flush(spool string) {
	if len(c.pending) == 0 {
		c.saveState()
		return
	}
	events := append([]Event(nil), c.pending...)
	cursors := make(map[string]cursor, len(c.cursors))
	for name, value := range c.cursors {
		cursors[name] = value
	}
	payload := batch{Version: 1, NodeID: c.nodeID, InstanceID: c.instanceID,
		BootID: c.bootID, KernelBootID: c.kernelBootID,
		LeaseGeneration: c.leaseGeneration.Load(), FirstSequence: events[0].Sequence,
		LastSequence: events[len(events)-1].Sequence, Events: events, Cursors: cursors}
	for _, event := range events {
		if event.RawDocker != "" {
			payload.Version = 2
			break
		}
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if err := json.NewEncoder(writer).Encode(payload); err != nil {
		c.setError(err)
		return
	}
	if err := writer.Close(); err != nil {
		c.setError(err)
		return
	}
	name := fmt.Sprintf("%020d-%020d.json.gz", payload.FirstSequence, payload.LastSequence)
	tmp := filepath.Join(spool, "."+name+".tmp")
	if err := writeFileDurable(tmp, compressed.Bytes(), 0600); err != nil {
		c.setError(err)
		return
	}
	if err := os.Rename(tmp, filepath.Join(spool, name)); err != nil {
		c.setError(err)
		return
	}
	syncDirectory(spool)
	c.pending = c.pending[:0]
	c.mu.Lock()
	c.status.PendingEvents = 0
	c.status.LastSequence = c.sequence
	c.mu.Unlock()
	c.saveState()
}

func (c *Collector) discardDisabled(spool string) {
	c.mu.RLock()
	raw := c.config.RawRecords
	c.mu.RUnlock()
	if raw {
		c.flush(spool)
		return
	}
	c.pending = c.pending[:0]
	for name, item := range c.tails {
		if info, err := os.Stat(item.source.Path); err == nil {
			item.cursor = cursor{Path: item.source.Path, Inode: fileInode(info), Offset: info.Size()}
			c.cursors[name] = item.cursor
		}
	}
	files, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
	for _, path := range files {
		_ = os.Remove(path)
	}
	c.mu.Lock()
	c.status.PendingEvents = 0
	c.status.SpoolBytes = 0
	c.status.SpoolBatches = 0
	c.status.OldestBatchAt = time.Time{}
	c.mu.Unlock()
	c.saveState()
}

func (c *Collector) uploadOne(ctx context.Context, spool string) bool {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()
	if !config.Enabled || config.UploadURL == "" {
		return false
	}
	files, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
	sort.Strings(files)
	if len(files) == 0 {
		c.updateSpoolStatus(spool)
		return false
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		c.setError(err)
		return false
	}
	value, err := readBatchBytes(data)
	if err != nil {
		c.quarantineBatch(spool, files[0], fmt.Errorf("decode queued batch: %w", err))
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, config.UploadURL, bytes.NewReader(data))
	if err != nil {
		c.setError(err)
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-O3-Node-ID", c.nodeID)
	req.Header.Set("X-O3-Instance-ID", c.instanceID)
	req.Header.Set("X-O3-Boot-ID", c.bootID)
	req.Header.Set("X-O3-Kernel-Boot-ID", c.kernelBootID)
	req.Header.Set("X-O3-Lease-Generation", strconv.FormatUint(c.leaseGeneration.Load(), 10))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := c.client.Do(req)
	if err != nil {
		c.setError(err)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		c.setError(fmt.Errorf("access-log upload returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(message))))
		return false
	}
	var ack uploadAck
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&ack); err != nil {
		c.setError(fmt.Errorf("access-log upload returned an invalid acknowledgement: %w", err))
		return false
	}
	if ack.AckSequence < value.LastSequence {
		c.setError(fmt.Errorf("access-log acknowledgement is behind batch: ack=%d batch=%d", ack.AckSequence, value.LastSequence))
		return false
	}
	if err := os.Remove(files[0]); err != nil && !errors.Is(err, os.ErrNotExist) {
		c.setError(err)
		return false
	}
	syncDirectory(spool)
	c.mu.Lock()
	c.status.LastUploadAt = time.Now().UTC()
	c.status.LastError = ""
	c.mu.Unlock()
	c.updateSpoolStatus(spool)
	return true
}

func (c *Collector) enforceSpool(spool string) {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()
	if config.RawRecords {
		// Raw transport never classifies or evicts queued records. In
		// particular, do not decompress the backlog on every timer tick.
		c.updateSpoolStatus(spool)
		return
	}
	files, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
	sort.Strings(files)
	type entry struct {
		path     string
		size     int64
		mod      time.Time
		events   int
		priority int
	}
	entries := []entry{}
	var total int64
	for _, path := range files {
		if info, err := os.Stat(path); err == nil {
			value, readErr := readBatch(path)
			if readErr != nil {
				c.quarantineBatch(spool, path, fmt.Errorf("recover queued batch: %w", readErr))
				continue
			}
			entries = append(entries, entry{path, info.Size(), info.ModTime(), len(value.Events), batchPriority(value)})
			total += info.Size()
		}
	}
	cutoff := time.Now().Add(-time.Duration(config.RetentionHours) * time.Hour)
	dropped := false
	for len(entries) > 0 && entries[0].mod.Before(cutoff) {
		item := entries[0]
		entries = entries[1:]
		if os.Remove(item.path) == nil {
			total -= item.size
			c.mu.Lock()
			c.status.DroppedBatches++
			c.status.DroppedEvents += uint64(item.events)
			c.status.LastDropAt = time.Now().UTC()
			c.mu.Unlock()
			dropped = true
		}
	}
	effective := c.effectiveSpoolLimit(spool, total)
	if total > effective {
		// Under disk pressure, discard unauthenticated/rejected aggregate noise
		// before accepted traffic, exact NAT tuples, or authenticated events.
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].priority != entries[j].priority {
				return entries[i].priority < entries[j].priority
			}
			return entries[i].mod.Before(entries[j].mod)
		})
		for len(entries) > 0 && total > effective {
			item := entries[0]
			entries = entries[1:]
			if os.Remove(item.path) == nil {
				total -= item.size
				c.mu.Lock()
				c.status.DroppedBatches++
				c.status.DroppedEvents += uint64(item.events)
				c.status.LastDropAt = time.Now().UTC()
				c.mu.Unlock()
				dropped = true
			}
		}
	}
	if dropped {
		c.saveState()
		syncDirectory(spool)
	}
	c.enforceQuarantine(spool, cutoff)
	c.updateSpoolStatus(spool)
}

func (c *Collector) enforceQuarantine(spool string, cutoff time.Time) {
	files, _ := filepath.Glob(filepath.Join(spool, "quarantine", "*.json.gz"))
	type quarantined struct {
		path string
		size int64
		mod  time.Time
	}
	items := make([]quarantined, 0, len(files))
	var total int64
	for _, path := range files {
		if info, err := os.Stat(path); err == nil {
			items = append(items, quarantined{path, info.Size(), info.ModTime()})
			total += info.Size()
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.Before(items[j].mod) })
	const maxQuarantineBytes = int64(64 << 20)
	changed := false
	for len(items) > 0 && (total > maxQuarantineBytes || items[0].mod.Before(cutoff)) {
		item := items[0]
		items = items[1:]
		if os.Remove(item.path) == nil {
			total -= item.size
			changed = true
		}
	}
	if changed {
		syncDirectory(filepath.Join(spool, "quarantine"))
	}
}

func (c *Collector) updateSpoolStatus(spool string) {
	files, _ := filepath.Glob(filepath.Join(spool, "*.json.gz"))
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
	quarantineFiles, _ := filepath.Glob(filepath.Join(spool, "quarantine", "*.json.gz"))
	var quarantineBytes int64
	for _, path := range quarantineFiles {
		if info, err := os.Stat(path); err == nil {
			quarantineBytes += info.Size()
		}
	}
	effective := c.effectiveSpoolLimit(spool, total)
	usage := 0.0
	if effective > 0 {
		usage = float64(total) * 100 / float64(effective)
	}
	level := "healthy"
	if usage >= 90 {
		level = "critical"
	} else if usage >= 75 {
		level = "warning"
	} else if usage >= 50 {
		level = "notice"
	}
	now := time.Now().UTC()
	oldestAge := int64(0)
	if !oldest.IsZero() {
		oldestAge = max(0, int64(now.Sub(oldest).Seconds()))
	}
	c.mu.Lock()
	c.status.SpoolBytes = total
	c.status.SpoolBatches = len(files)
	c.status.ConfiguredSpoolBytes = c.config.MaxSpoolBytes
	c.status.EffectiveSpoolBytes = effective
	c.status.SpoolUsagePercent = usage
	c.status.PressureLevel = level
	c.status.OldestBatchAgeSeconds = oldestAge
	if !c.status.LastUploadAt.IsZero() {
		c.status.LastUploadAgeSeconds = max(0, int64(now.Sub(c.status.LastUploadAt).Seconds()))
	}
	c.status.QuarantineBytes = quarantineBytes
	c.status.OldestBatchAt = oldest
	c.mu.Unlock()
}

func batchPriority(value batch) int {
	priority := 0
	for _, event := range value.Events {
		switch {
		case event.UserKey != "" || event.Outcome == "nat_mapping":
			return 2
		case event.Outcome == "accepted":
			priority = 1
		}
	}
	return priority
}

func (c *Collector) effectiveSpoolLimit(spool string, current int64) int64 {
	c.mu.RLock()
	configured := c.config.MaxSpoolBytes
	c.mu.RUnlock()
	return c.spoolLimit(spool, current, configured)
}

func filesystemSpoolLimit(spool string, current, configured int64) int64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(spool, &stat); err != nil {
		return configured
	}
	total := int64(stat.Blocks) * int64(stat.Bsize)
	available := int64(stat.Bavail) * int64(stat.Bsize)
	return calculateSpoolLimit(current, configured, total, available)
}

func calculateSpoolLimit(current, configured, total, available int64) int64 {
	const adaptiveCeiling = int64(512 << 20)
	reserve := max(int64(2<<30), total/10)
	permitted := max(int64(0), current+available-reserve)
	target := max(configured, adaptiveCeiling)
	return max(int64(0), min(target, permitted))
}

func (c *Collector) quarantineBatch(spool, path string, cause error) {
	directory := filepath.Join(spool, "quarantine")
	if err := os.MkdirAll(directory, 0700); err != nil {
		c.setError(fmt.Errorf("quarantine corrupt access batch: %w", err))
		return
	}
	target := filepath.Join(directory, filepath.Base(path))
	if err := os.Rename(path, target); err != nil {
		c.setError(fmt.Errorf("quarantine corrupt access batch: %w", err))
		return
	}
	syncDirectory(spool)
	syncDirectory(directory)
	c.mu.Lock()
	c.status.CorruptBatches++
	c.status.LastDropAt = time.Now().UTC()
	c.mu.Unlock()
	c.saveState()
	c.setError(cause)
	c.updateSpoolStatus(spool)
}

func fileInode(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}

func (c *Collector) loadState() {
	data, err := os.ReadFile(filepath.Join(c.stateDir, "access-state.json"))
	if err == nil {
		var value struct {
			Sequence       uint64            `json:"sequence"`
			Cursors        map[string]cursor `json:"cursors"`
			EdgeCounters   map[string]uint64 `json:"edge_counters"`
			DroppedBatches uint64            `json:"dropped_batches"`
			DroppedEvents  uint64            `json:"dropped_events"`
			LastDropAt     time.Time         `json:"last_drop_at"`
			CorruptBatches uint64            `json:"corrupt_batches"`
		}
		if json.Unmarshal(data, &value) == nil {
			c.sequence = value.Sequence
			c.status.LastSequence = value.Sequence
			if value.Cursors != nil {
				c.cursors = value.Cursors
			}
			if value.EdgeCounters != nil {
				c.edgeCounters = value.EdgeCounters
			}
			c.status.DroppedBatches = value.DroppedBatches
			c.status.DroppedEvents = value.DroppedEvents
			c.status.LastDropAt = value.LastDropAt
			c.status.CorruptBatches = value.CorruptBatches
		}
	}
	c.recoverSpoolState()
}

func (c *Collector) recoverSpoolState() {
	files, _ := filepath.Glob(filepath.Join(c.stateDir, "access-spool", "*.json.gz"))
	sort.Strings(files)
	for _, path := range files {
		value, err := readBatch(path)
		if err != nil {
			c.quarantineBatch(filepath.Dir(path), path, fmt.Errorf("recover queued batch: %w", err))
			continue
		}
		if value.LastSequence > c.sequence {
			c.sequence = value.LastSequence
		}
		for name, recovered := range value.Cursors {
			current, exists := c.cursors[name]
			if !exists || current.Path != recovered.Path || current.Inode != recovered.Inode || recovered.Offset > current.Offset {
				c.cursors[name] = recovered
			}
		}
	}
	c.status.LastSequence = c.sequence
}

func (c *Collector) saveState() {
	if err := os.MkdirAll(c.stateDir, 0700); err != nil {
		c.setError(err)
		return
	}
	c.mu.RLock()
	value := struct {
		Sequence       uint64            `json:"sequence"`
		Cursors        map[string]cursor `json:"cursors"`
		EdgeCounters   map[string]uint64 `json:"edge_counters,omitempty"`
		DroppedBatches uint64            `json:"dropped_batches,omitempty"`
		DroppedEvents  uint64            `json:"dropped_events,omitempty"`
		LastDropAt     time.Time         `json:"last_drop_at,omitempty"`
		CorruptBatches uint64            `json:"corrupt_batches,omitempty"`
	}{c.sequence, c.cursors, c.edgeCounters, c.status.DroppedBatches, c.status.DroppedEvents, c.status.LastDropAt, c.status.CorruptBatches}
	c.mu.RUnlock()
	data, err := json.Marshal(value)
	if err != nil {
		c.setError(err)
		return
	}
	tmp := filepath.Join(c.stateDir, ".access-state.json.tmp")
	if err = writeFileDurable(tmp, data, 0600); err == nil {
		err = os.Rename(tmp, filepath.Join(c.stateDir, "access-state.json"))
		if err == nil {
			syncDirectory(c.stateDir)
		}
	}
	if err != nil {
		c.setError(err)
	}
}

func readBatch(path string) (batch, error) {
	file, err := os.Open(path)
	if err != nil {
		return batch{}, err
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		return batch{}, err
	}
	defer reader.Close()
	var value batch
	err = json.NewDecoder(reader).Decode(&value)
	return value, err
}

func readBatchBytes(data []byte) (batch, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return batch{}, err
	}
	defer reader.Close()
	var value batch
	err = json.NewDecoder(reader).Decode(&value)
	return value, err
}

func writeFileDurable(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func syncDirectory(path string) {
	directory, err := os.Open(path)
	if err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
}

func (c *Collector) setError(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.status.LastError = err.Error()
	c.mu.Unlock()
	slog.Warn("access-log collector", "err", err)
}
