package netopt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeIO struct {
	mu          sync.Mutex
	facts       Facts
	values      map[string]string
	unsupported map[string]bool
	writeErrors map[string]error
	writes      []string
	baseline    map[string]string
}

func newFakeIO(f Facts) *fakeIO {
	p := Calculate(f, "")
	return &fakeIO{facts: f, values: cloneMap(p.Values), unsupported: map[string]bool{}, writeErrors: map[string]error{}}
}
func (f *fakeIO) ReadFacts(context.Context) (Facts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.facts, nil
}
func (f *fakeIO) ReadSysctl(_ context.Context, k string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unsupported[k] {
		return "", ErrUnsupported
	}
	v, ok := f.values[k]
	if !ok {
		return "", ErrUnsupported
	}
	return v, nil
}
func (f *fakeIO) WriteSysctl(_ context.Context, k, v string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.writeErrors[k]; e != nil {
		return e
	}
	if f.unsupported[k] {
		return ErrUnsupported
	}
	f.values[k] = v
	f.writes = append(f.writes, k+"="+v)
	return nil
}
func (f *fakeIO) WriteBaseline(_ context.Context, v map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.baseline = cloneMap(v)
	return nil
}

type memoryStore struct {
	mu sync.Mutex
	s  Snapshot
}

func (m *memoryStore) LoadNetworkProfile(out *Snapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	*out = m.s
	return nil
}
func (m *memoryStore) SaveNetworkProfile(in Snapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s = in
	return nil
}

func TestCalculateResourceMatrix(t *testing.T) {
	tests := []struct {
		cpu                       int
		ram                       uint64
		conn, file, backlog, rmem string
	}{{1, 2 * GiB, "262144", "1048576", "65536", "16777216"}, {2, 4 * GiB, "262144", "1048576", "65536", "16777216"}, {4, 8 * GiB, "524288", "1048576", "131072", "33554432"}, {8, 16 * GiB, "1048576", "2097152", "250000", "33554432"}, {16, 32 * GiB, "2097152", "4194304", "250000", "67108864"}}
	for _, tt := range tests {
		p := Calculate(Facts{CPUCount: tt.cpu, RAMBytes: tt.ram}, "1000-1002,63002")
		if p.Values["net.netfilter.nf_conntrack_max"] != tt.conn || p.Values["fs.file-max"] != tt.file || p.Values["net.core.netdev_max_backlog"] != tt.backlog || p.Values["net.core.rmem_max"] != tt.rmem {
			t.Errorf("bad matrix cpu=%d ram=%d: %#v", tt.cpu, tt.ram, p.Values)
		}
		if p.Values["net.ipv4.ip_local_reserved_ports"] != "1000-1002,63002,63003" {
			t.Fatal(p.Values["net.ipv4.ip_local_reserved_ports"])
		}
	}
}
func TestOptionalFeaturesAndStableRevision(t *testing.T) {
	p := Calculate(Facts{CPUCount: 4, RAMBytes: 8 * GiB, FQSupported: true, AvailableCongestionControls: []string{"cubic", "bbr"}}, "")
	if p.Values["net.core.default_qdisc"] != "fq" || p.Values["net.ipv4.tcp_congestion_control"] != "bbr" {
		t.Fatal(p.Values)
	}
	if Revision(map[string]string{"b": "2", "a": "1"}) != Revision(map[string]string{"a": "1", "b": "2"}) {
		t.Fatal("unstable revision")
	}
}
func TestWritesOnlyDriftAndReady(t *testing.T) {
	facts := Facts{CPUCount: 4, RAMBytes: 8 * GiB, Kernel: "6.8", FQSupported: true, AvailableCongestionControls: []string{"bbr"}}
	io := newFakeIO(facts)
	io.values["net.ipv4.ip_forward"] = "0"
	io.values["net.core.somaxconn"] = "4096"
	o := New(io, &memoryStore{}, time.Minute)
	if e := o.Reconcile(context.Background(), "startup"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-o.Ready():
	default:
		t.Fatal("not ready")
	}
	s := o.Snapshot()
	if s.State != "converged" || len(s.Applied) != 2 || len(io.writes) != 2 || !s.CriticalReady {
		t.Fatalf("%+v writes=%v", s, io.writes)
	}
}
func TestUnsafeDecreasesDeferredAndBootBaselineLowered(t *testing.T) {
	facts := Facts{CPUCount: 2, RAMBytes: 4 * GiB, Kernel: "6.8", ConntrackCount: 200000, FileHandlesAllocated: 700000}
	io := newFakeIO(facts)
	io.values["net.netfilter.nf_conntrack_max"] = "1048576"
	io.values["fs.file-max"] = "2097152"
	o := New(io, &memoryStore{}, time.Minute)
	if e := o.Reconcile(context.Background(), "startup"); e != nil {
		t.Fatal(e)
	}
	if o.Snapshot().State != "deferred" || len(o.Snapshot().Deferred) != 2 || io.values["net.netfilter.nf_conntrack_max"] != "1048576" || io.baseline["net.netfilter.nf_conntrack_max"] != "262144" {
		t.Fatalf("snapshot=%+v live=%s baseline=%s", o.Snapshot(), io.values["net.netfilter.nf_conntrack_max"], io.baseline["net.netfilter.nf_conntrack_max"])
	}
}
func TestSafeDecreaseApplies(t *testing.T) {
	facts := Facts{CPUCount: 2, RAMBytes: 4 * GiB, Kernel: "6.8", ConntrackCount: 1000, FileHandlesAllocated: 1000}
	io := newFakeIO(facts)
	io.values["net.netfilter.nf_conntrack_max"] = "1048576"
	io.values["fs.file-max"] = "2097152"
	o := New(io, &memoryStore{}, time.Minute)
	if e := o.Reconcile(context.Background(), "startup"); e != nil {
		t.Fatal(e)
	}
	if len(o.Snapshot().Deferred) != 0 || io.values["net.netfilter.nf_conntrack_max"] != "262144" {
		t.Fatal(o.Snapshot())
	}
}

func TestLiveCapacityCeilingsNeverShrinkOnBusyRuntime(t *testing.T) {
	facts := Facts{CPUCount: 2, RAMBytes: 4 * GiB, Kernel: "6.8"}
	io := newFakeIO(facts)
	io.values["net.core.netdev_max_backlog"] = "250000"
	io.values["net.core.rmem_max"] = "67108864"
	io.values["net.ipv4.tcp_max_syn_backlog"] = "65535"
	o := New(io, &memoryStore{}, time.Minute)
	if err := o.Reconcile(context.Background(), "resource_resize"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"net.core.netdev_max_backlog", "net.core.rmem_max",
		"net.ipv4.tcp_max_syn_backlog",
	} {
		if o.Snapshot().Deferred[key] == "" {
			t.Fatalf("%s was not deferred: %+v", key, o.Snapshot())
		}
		if io.values[key] == io.baseline[key] {
			t.Fatalf("%s live value unexpectedly shrank to boot baseline", key)
		}
	}
}
func TestCriticalAndOptionalFailures(t *testing.T) {
	facts := Facts{CPUCount: 2, RAMBytes: 4 * GiB, Kernel: "6.8"}
	io := newFakeIO(facts)
	io.values["net.core.somaxconn"] = "1"
	io.writeErrors["net.core.somaxconn"] = errors.New("denied")
	o := New(io, &memoryStore{}, time.Minute)
	if o.Reconcile(context.Background(), "startup") == nil {
		t.Fatal("missing optional error")
	}
	select {
	case <-o.Ready():
	default:
		t.Fatal("optional failure gated forwarding")
	}
	criticalIO := newFakeIO(facts)
	criticalIO.values["net.ipv4.ip_forward"] = "0"
	criticalIO.writeErrors["net.ipv4.ip_forward"] = errors.New("read-only")
	critical := New(criticalIO, &memoryStore{}, time.Minute)
	var ce *CriticalError
	if !errors.As(critical.Reconcile(context.Background(), "startup"), &ce) {
		t.Fatal("missing critical error")
	}
	select {
	case <-critical.Ready():
		t.Fatal("critical failure ready")
	default:
	}
}
func TestUnsupportedAndChangeTriggers(t *testing.T) {
	facts := Facts{CPUCount: 2, RAMBytes: 4 * GiB, Kernel: "6.8"}
	io := newFakeIO(facts)
	io.unsupported["net.netfilter.nf_conntrack_udp_timeout_stream"] = true
	o := New(io, &memoryStore{}, time.Minute)
	if e := o.Reconcile(context.Background(), "startup"); e != nil {
		t.Fatal(e)
	}
	if len(o.Snapshot().Unsupported) != 1 {
		t.Fatal(o.Snapshot())
	}
	io.facts.CPUCount = 4
	if e := o.Reconcile(context.Background(), "periodic"); e != nil {
		t.Fatal(e)
	}
	if o.Snapshot().Trigger != "resource_resize" {
		t.Fatal(o.Snapshot().Trigger)
	}
	io.facts.Kernel = "6.9"
	if e := o.Reconcile(context.Background(), "periodic"); e != nil {
		t.Fatal(e)
	}
	if o.Snapshot().Trigger != "kernel_change" {
		t.Fatal(o.Snapshot().Trigger)
	}
}
func TestJitterBounds(t *testing.T) {
	o := New(newFakeIO(Facts{CPUCount: 1, RAMBytes: 2 * GiB}), &memoryStore{}, 5*time.Minute)
	for i := 0; i < 1000; i++ {
		d := o.jitter(5 * time.Minute)
		if d < 4*time.Minute || d > 6*time.Minute {
			t.Fatal(d)
		}
	}
}
func TestLinuxBaselineAtomicSorted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "network-profile.conf")
	l := &LinuxIO{BaselinePath: path}
	if e := l.WriteBaseline(context.Background(), map[string]string{"z.key": "2", "a.key": "1"}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(b), "a.key = 1\nz.key = 2\n") {
		t.Fatal(string(b))
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".*.tmp"))
	if len(matches) > 0 {
		t.Fatal(matches)
	}
}
func writeFixture(t *testing.T, root, name, value string) {
	t.Helper()
	path := filepath.Join(root, name)
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte(value), 0644); e != nil {
		t.Fatal(e)
	}
}
func TestLinuxReadsFreshFactsAndCPUFallback(t *testing.T) {
	root := t.TempDir()
	proc, sys, modules := filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "modules")
	writeFixture(t, sys, "devices/system/cpu/online", "0-3,8-9\n")
	writeFixture(t, proc, "meminfo", "MemTotal: 8388608 kB\n")
	writeFixture(t, proc, "sys/kernel/osrelease", "6.8-test\n")
	writeFixture(t, proc, "sys/fs/file-nr", "123 0 999\n")
	writeFixture(t, proc, "sys/net/netfilter/nf_conntrack_count", "456\n")
	writeFixture(t, proc, "sys/net/netfilter/nf_conntrack_max", "1048576\n")
	writeFixture(t, proc, "sys/net/ipv4/tcp_available_congestion_control", "reno cubic bbr\n")
	writeFixture(t, proc, "sys/net/core/default_qdisc", "fq\n")
	writeFixture(t, sys, "block/zram0/disksize", "1\n")
	writeFixture(t, modules, "6.8-test/kernel/net/sched/sch_fq.ko.xz", "")
	l := &LinuxIO{ProcRoot: proc, SysRoot: sys, ModulesRoot: modules}
	facts, e := l.ReadFacts(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if facts.CPUCount != 6 || facts.RAMBytes != 8*GiB || facts.ConntrackCount != 456 || facts.ConntrackMax != 1048576 || facts.FileHandlesAllocated != 123 || !facts.ZRAMPresent || !facts.FQSupported {
		t.Fatalf("%+v", facts)
	}
	fallback := filepath.Join(root, "fallback")
	writeFixture(t, fallback, "proc/stat", "cpu 1 2 3 4\ncpu0 1\ncpu1 1\n")
	fl := &LinuxIO{ProcRoot: filepath.Join(fallback, "proc"), SysRoot: filepath.Join(fallback, "missing")}
	if count, e := fl.cpuCount(); e != nil || count != 2 {
		t.Fatalf("count=%d err=%v", count, e)
	}
}
