package hostmetrics

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Reader makes the Linux procfs/sysfs sampler deterministic in tests.
type Reader interface {
	ReadFile(string) ([]byte, error)
}

type osReader struct{}

func (osReader) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

type Network struct {
	Interface          string   `json:"interface,omitempty"`
	RXBytesTotal       *uint64  `json:"rx_bytes_total"`
	TXBytesTotal       *uint64  `json:"tx_bytes_total"`
	RXBytesPerSecond   *float64 `json:"rx_bytes_per_second"`
	TXBytesPerSecond   *float64 `json:"tx_bytes_per_second"`
	RXDroppedTotal     *uint64  `json:"rx_dropped_total"`
	TXDroppedTotal     *uint64  `json:"tx_dropped_total"`
	RXDroppedPerSecond *float64 `json:"rx_dropped_per_second"`
	TXDroppedPerSecond *float64 `json:"tx_dropped_per_second"`
	RXErrorsTotal      *uint64  `json:"rx_errors_total"`
	TXErrorsTotal      *uint64  `json:"tx_errors_total"`
	RXErrorsPerSecond  *float64 `json:"rx_errors_per_second"`
	TXErrorsPerSecond  *float64 `json:"tx_errors_per_second"`
}

type Load struct {
	One       float64 `json:"one"`
	Five      float64 `json:"five"`
	Fifteen   float64 `json:"fifteen"`
	CPUCount  int     `json:"cpu_count"`
	OnePerCPU float64 `json:"one_per_cpu"`
}

type Pressure struct {
	SomeAvg10  float64 `json:"some_avg10"`
	SomeAvg60  float64 `json:"some_avg60"`
	SomeAvg300 float64 `json:"some_avg300"`
	FullAvg10  float64 `json:"full_avg10"`
	FullAvg60  float64 `json:"full_avg60"`
	FullAvg300 float64 `json:"full_avg300"`
}
type PressureSet struct {
	CPU Pressure `json:"cpu"`
}
type TCP struct {
	RetransmitsTotal         *uint64  `json:"retransmits_total"`
	RetransmitsPerSecond     *float64 `json:"retransmits_per_second"`
	InErrorsTotal            *uint64  `json:"in_errors_total"`
	InErrorsPerSecond        *float64 `json:"in_errors_per_second"`
	ListenDropsTotal         *uint64  `json:"listen_drops_total"`
	ListenDropsPerSecond     *float64 `json:"listen_drops_per_second"`
	ListenOverflowsTotal     *uint64  `json:"listen_overflows_total"`
	ListenOverflowsPerSecond *float64 `json:"listen_overflows_per_second"`
	BacklogDropsTotal        *uint64  `json:"backlog_drops_total"`
	BacklogDropsPerSecond    *float64 `json:"backlog_drops_per_second"`
}
type Softnet struct {
	DroppedTotal          *uint64  `json:"dropped_total"`
	DroppedPerSecond      *float64 `json:"dropped_per_second"`
	TimeSqueezedTotal     *uint64  `json:"time_squeezed_total"`
	TimeSqueezedPerSecond *float64 `json:"time_squeezed_per_second"`
}
type Conntrack struct {
	Count   *uint64  `json:"count"`
	Max     *uint64  `json:"max"`
	Percent *float64 `json:"percent"`
}

// Hardware contains machine facts that are effectively static for the life of
// the agent process. Sampler caches this once instead of rereading procfs on
// every telemetry tick.
type Hardware struct {
	CPUModel        string `json:"cpu_model,omitempty"`
	CPULogicalCount int    `json:"cpu_logical_count"`
	Architecture    string `json:"architecture"`
	OSName          string `json:"os_name,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	Kernel          string `json:"kernel,omitempty"`
	PublicIPv6      string `json:"public_ipv6,omitempty"`
}

type Snapshot struct {
	SampledAt        time.Time    `json:"sampled_at"`
	SampleIntervalMS int64        `json:"sample_interval_ms"`
	CPUPercent       *float64     `json:"cpu_percent"`
	MemoryUsedBytes  *uint64      `json:"memory_used_bytes"`
	MemoryTotalBytes *uint64      `json:"memory_total_bytes"`
	Network          Network      `json:"network"`
	Load             *Load        `json:"load,omitempty"`
	Pressure         *PressureSet `json:"pressure,omitempty"`
	TCP              TCP          `json:"tcp"`
	Softnet          Softnet      `json:"softnet"`
	Conntrack        Conntrack    `json:"conntrack"`
	Hardware         Hardware     `json:"hardware"`
	UptimeSeconds    *float64     `json:"uptime_seconds"`
}

type cpuCounters struct{ total, idle uint64 }
type networkCounters struct {
	iface                                            string
	rx, tx, rxDropped, txDropped, rxErrors, txErrors uint64
}
type healthCounters struct{ retransmits, inErrors, listenDrops, listenOverflows, backlogDrops, softnetDrops, timeSqueezed uint64 }

type Sampler struct {
	reader    Reader
	interval  time.Duration
	now       func() time.Time
	mu        sync.RWMutex
	current   Snapshot
	previous  time.Time
	cpu       *cpuCounters
	network   *networkCounters
	networkAt time.Time
	health    *healthCounters
	healthAt  time.Time
	hardware  Hardware
}

func New() *Sampler { return NewWithReader(osReader{}, time.Second) }

func NewWithReader(reader Reader, interval time.Duration) *Sampler {
	if interval <= 0 {
		interval = time.Second
	}
	return &Sampler{reader: reader, interval: interval, now: time.Now, hardware: readHardware(reader)}
}

// Run samples in the background. Call Sample once before Run when an immediate
// totals-only snapshot is desirable.
func (s *Sampler) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Sample()
		}
	}
}

func (s *Sampler) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

func (s *Sampler) Sample() Snapshot {
	now := s.now().UTC()
	cpu, cpuErr := readCPU(s.reader)
	total, used, memoryErr := readMemory(s.reader)
	network, networkErr := readNetwork(s.reader)
	load, loadErr := readLoad(s.reader)
	pressure, pressureErr := readPressure(s.reader)
	health, healthErr := readHealthCounters(s.reader)
	conntrack, conntrackErr := readConntrack(s.reader)
	uptime, uptimeErr := readUptime(s.reader)

	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot := Snapshot{SampledAt: now, Hardware: s.hardware}
	if uptimeErr == nil {
		snapshot.UptimeSeconds = pointer(uptime)
	}
	if !s.previous.IsZero() {
		snapshot.SampleIntervalMS = now.Sub(s.previous).Milliseconds()
		if snapshot.SampleIntervalMS < 0 {
			snapshot.SampleIntervalMS = 0
		}
	}
	if memoryErr == nil {
		snapshot.MemoryTotalBytes = pointer(total)
		snapshot.MemoryUsedBytes = pointer(used)
	}
	if loadErr == nil {
		snapshot.Load = &load
	}
	if pressureErr == nil {
		snapshot.Pressure = &PressureSet{CPU: pressure}
	}
	if conntrackErr == nil {
		snapshot.Conntrack = conntrack
	}
	if cpuErr == nil {
		if s.cpu != nil && cpu.total >= s.cpu.total && cpu.idle >= s.cpu.idle {
			deltaTotal, deltaIdle := cpu.total-s.cpu.total, cpu.idle-s.cpu.idle
			if deltaTotal > 0 && deltaIdle <= deltaTotal {
				value := float64(deltaTotal-deltaIdle) * 100 / float64(deltaTotal)
				snapshot.CPUPercent = &value
			}
		}
		s.cpu = &cpu
	}
	if networkErr == nil {
		snapshot.Network.Interface = network.iface
		snapshot.Network.RXBytesTotal = pointer(network.rx)
		snapshot.Network.TXBytesTotal = pointer(network.tx)
		snapshot.Network.RXDroppedTotal = pointer(network.rxDropped)
		snapshot.Network.TXDroppedTotal = pointer(network.txDropped)
		snapshot.Network.RXErrorsTotal = pointer(network.rxErrors)
		snapshot.Network.TXErrorsTotal = pointer(network.txErrors)
		seconds := now.Sub(s.networkAt).Seconds()
		if s.network != nil && s.network.iface == network.iface && seconds > 0 && network.rx >= s.network.rx && network.tx >= s.network.tx {
			rx := float64(network.rx-s.network.rx) / seconds
			tx := float64(network.tx-s.network.tx) / seconds
			snapshot.Network.RXBytesPerSecond = &rx
			snapshot.Network.TXBytesPerSecond = &tx
			snapshot.Network.RXDroppedPerSecond = counterRate(network.rxDropped, s.network.rxDropped, seconds)
			snapshot.Network.TXDroppedPerSecond = counterRate(network.txDropped, s.network.txDropped, seconds)
			snapshot.Network.RXErrorsPerSecond = counterRate(network.rxErrors, s.network.rxErrors, seconds)
			snapshot.Network.TXErrorsPerSecond = counterRate(network.txErrors, s.network.txErrors, seconds)
		}
		s.network = &network
		s.networkAt = now
	}
	if healthErr == nil {
		snapshot.TCP.RetransmitsTotal = pointer(health.retransmits)
		snapshot.TCP.InErrorsTotal = pointer(health.inErrors)
		snapshot.TCP.ListenDropsTotal = pointer(health.listenDrops)
		snapshot.TCP.ListenOverflowsTotal = pointer(health.listenOverflows)
		snapshot.TCP.BacklogDropsTotal = pointer(health.backlogDrops)
		snapshot.Softnet.DroppedTotal = pointer(health.softnetDrops)
		snapshot.Softnet.TimeSqueezedTotal = pointer(health.timeSqueezed)
		seconds := now.Sub(s.healthAt).Seconds()
		if s.health != nil && seconds > 0 {
			snapshot.TCP.RetransmitsPerSecond = counterRate(health.retransmits, s.health.retransmits, seconds)
			snapshot.TCP.InErrorsPerSecond = counterRate(health.inErrors, s.health.inErrors, seconds)
			snapshot.TCP.ListenDropsPerSecond = counterRate(health.listenDrops, s.health.listenDrops, seconds)
			snapshot.TCP.ListenOverflowsPerSecond = counterRate(health.listenOverflows, s.health.listenOverflows, seconds)
			snapshot.TCP.BacklogDropsPerSecond = counterRate(health.backlogDrops, s.health.backlogDrops, seconds)
			snapshot.Softnet.DroppedPerSecond = counterRate(health.softnetDrops, s.health.softnetDrops, seconds)
			snapshot.Softnet.TimeSqueezedPerSecond = counterRate(health.timeSqueezed, s.health.timeSqueezed, seconds)
		}
		s.health, s.healthAt = &health, now
	}
	s.previous = now
	s.current = snapshot
	return snapshot
}

func pointer[T any](value T) *T { return &value }

func readHardware(reader Reader) Hardware {
	hardware := Hardware{CPULogicalCount: runtime.NumCPU(), Architecture: runtime.GOARCH}
	if data, err := reader.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 && (strings.TrimSpace(parts[0]) == "model name" || strings.TrimSpace(parts[0]) == "Model") {
				hardware.CPUModel = strings.TrimSpace(parts[1])
				break
			}
		}
	}
	if data, err := reader.ReadFile("/etc/os-release"); err == nil {
		values := map[string]string{}
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				values[parts[0]] = strings.Trim(strings.TrimSpace(parts[1]), "\"")
			}
		}
		hardware.OSName = values["NAME"]
		hardware.OSVersion = values["VERSION_ID"]
	}
	if data, err := reader.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		hardware.Kernel = strings.TrimSpace(string(data))
	}
	if data, err := reader.ReadFile("/proc/net/if_inet6"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 6 || fields[3] != "00" || fields[4] != "00" {
				continue
			}
			raw := fields[0]
			if len(raw) != 32 {
				continue
			}
			groups := make([]string, 0, 8)
			for i := 0; i < len(raw); i += 4 {
				groups = append(groups, raw[i:i+4])
			}
			hardware.PublicIPv6 = strings.Join(groups, ":")
			break
		}
	}
	return hardware
}

func readUptime(reader Reader) (float64, error) {
	data, err := reader.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, errors.New("invalid /proc/uptime")
	}
	return strconv.ParseFloat(fields[0], 64)
}

func counterRate(current, previous uint64, seconds float64) *float64 {
	if seconds <= 0 || current < previous {
		return nil
	}
	value := float64(current-previous) / seconds
	return &value
}

func readCPU(reader Reader) (cpuCounters, error) {
	data, err := reader.ReadFile("/proc/stat")
	if err != nil {
		return cpuCounters{}, err
	}
	fields := strings.Fields(strings.SplitN(string(data), "\n", 2)[0])
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuCounters{}, errors.New("invalid /proc/stat cpu line")
	}
	var values []uint64
	for _, raw := range fields[1:] {
		value, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return cpuCounters{}, fmt.Errorf("parse cpu counter: %w", err)
		}
		values = append(values, value)
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	idle := values[3]
	if len(values) > 4 {
		idle += values[4]
	}
	return cpuCounters{total: total, idle: idle}, nil
}

func readMemory(reader Reader) (uint64, uint64, error) {
	data, err := reader.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, err
	}
	values := map[string]uint64{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err == nil {
			values[strings.TrimSuffix(fields[0], ":")] = value * 1024
		}
	}
	total := values["MemTotal"]
	if total == 0 {
		return 0, 0, errors.New("MemTotal missing from /proc/meminfo")
	}
	available, ok := values["MemAvailable"]
	if !ok {
		available = values["MemFree"] + values["Buffers"] + values["Cached"] + values["SReclaimable"]
		if shmem := values["Shmem"]; shmem < available {
			available -= shmem
		}
	}
	if available > total {
		available = total
	}
	return total, total - available, nil
}

func readNetwork(reader Reader) (networkCounters, error) {
	data, err := reader.ReadFile("/proc/net/route")
	if err != nil {
		return networkCounters{}, err
	}
	iface := ""
	bestMetric := uint64(^uint64(0))
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" {
			continue
		}
		flags, flagErr := strconv.ParseUint(fields[3], 16, 64)
		metric, metricErr := strconv.ParseUint(fields[6], 10, 64)
		if flagErr != nil || metricErr != nil || flags&1 == 0 {
			continue
		}
		if iface == "" || metric < bestMetric {
			iface, bestMetric = fields[0], metric
		}
	}
	if iface == "" {
		return networkCounters{}, errors.New("default route interface not found")
	}
	read := func(name string) (uint64, error) {
		return readCounter(reader, "/sys/class/net/"+iface+"/statistics/"+name)
	}
	rx, err := read("rx_bytes")
	if err != nil {
		return networkCounters{}, err
	}
	tx, err := read("tx_bytes")
	if err != nil {
		return networkCounters{}, err
	}
	rxDropped, _ := read("rx_dropped")
	txDropped, _ := read("tx_dropped")
	rxErrors, _ := read("rx_errors")
	txErrors, _ := read("tx_errors")
	return networkCounters{iface: iface, rx: rx, tx: tx, rxDropped: rxDropped, txDropped: txDropped, rxErrors: rxErrors, txErrors: txErrors}, nil
}

func readCounter(reader Reader, path string) (uint64, error) {
	data, err := reader.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

func readLoad(reader Reader) (Load, error) {
	data, err := reader.ReadFile("/proc/loadavg")
	if err != nil {
		return Load{}, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return Load{}, errors.New("invalid /proc/loadavg")
	}
	values := make([]float64, 3)
	for i := range values {
		values[i], err = strconv.ParseFloat(fields[i], 64)
		if err != nil {
			return Load{}, err
		}
	}
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	return Load{One: values[0], Five: values[1], Fifteen: values[2], CPUCount: cpus, OnePerCPU: values[0] / float64(cpus)}, nil
}

func readPressure(reader Reader) (Pressure, error) {
	data, err := reader.ReadFile("/proc/pressure/cpu")
	if err != nil {
		return Pressure{}, err
	}
	result := Pressure{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		values := map[string]float64{}
		for _, field := range fields[1:] {
			parts := strings.SplitN(field, "=", 2)
			if len(parts) != 2 {
				continue
			}
			value, e := strconv.ParseFloat(parts[1], 64)
			if e != nil {
				continue
			}
			values[parts[0]] = value
		}
		if fields[0] == "some" {
			result.SomeAvg10, result.SomeAvg60, result.SomeAvg300 = values["avg10"], values["avg60"], values["avg300"]
		}
		if fields[0] == "full" {
			result.FullAvg10, result.FullAvg60, result.FullAvg300 = values["avg10"], values["avg60"], values["avg300"]
		}
	}
	return result, nil
}

func procMap(reader Reader, path, prefix string) (map[string]uint64, error) {
	data, err := reader.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i := 0; i+1 < len(lines); i++ {
		head, values := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(head) < 2 || len(values) != len(head) || strings.TrimSuffix(head[0], ":") != prefix || strings.TrimSuffix(values[0], ":") != prefix {
			continue
		}
		result := map[string]uint64{}
		for j := 1; j < len(head); j++ {
			if value, e := strconv.ParseUint(values[j], 10, 64); e == nil {
				result[head[j]] = value
			}
		}
		return result, nil
	}
	return nil, fmt.Errorf("%s counters missing from %s", prefix, path)
}

func readHealthCounters(reader Reader) (healthCounters, error) {
	tcp, err := procMap(reader, "/proc/net/snmp", "Tcp")
	if err != nil {
		return healthCounters{}, err
	}
	ext, err := procMap(reader, "/proc/net/netstat", "TcpExt")
	if err != nil {
		return healthCounters{}, err
	}
	data, err := reader.ReadFile("/proc/net/softnet_stat")
	if err != nil {
		return healthCounters{}, err
	}
	var dropped, squeezed uint64
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		a, e1 := strconv.ParseUint(fields[1], 16, 64)
		b, e2 := strconv.ParseUint(fields[2], 16, 64)
		if e1 == nil {
			dropped += a
		}
		if e2 == nil {
			squeezed += b
		}
	}
	return healthCounters{retransmits: tcp["RetransSegs"], inErrors: tcp["InErrs"], listenDrops: ext["ListenDrops"], listenOverflows: ext["ListenOverflows"], backlogDrops: ext["TCPBacklogDrop"], softnetDrops: dropped, timeSqueezed: squeezed}, nil
}

func readConntrack(reader Reader) (Conntrack, error) {
	count, err := readCounter(reader, "/proc/sys/net/netfilter/nf_conntrack_count")
	if err != nil {
		return Conntrack{}, err
	}
	max, err := readCounter(reader, "/proc/sys/net/netfilter/nf_conntrack_max")
	if err != nil {
		return Conntrack{}, err
	}
	result := Conntrack{Count: pointer(count), Max: pointer(max)}
	if max > 0 {
		value := float64(count) * 100 / float64(max)
		result.Percent = &value
	}
	return result, nil
}
